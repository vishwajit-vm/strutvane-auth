/**
 * Personal access tokens (Sanctum's `personal_access_tokens`, with stricter defaults).
 *
 * - Format `svp_<40 random base62><6 base62 CRC-32>`: a scanner-friendly prefix and a checksum,
 *   parsed strictly before any lookup.
 * - Shown ONCE at creation; only a keyed SHA-256 digest is stored.
 * - Abilities (`post.view`, `post.*`, `*`) must stay within the app's configured patterns; the
 *   effective permission is `policy(user) AND token.can(ability)` (the framework's guard does the
 *   AND).
 * - Expires after 1 year by default (Sanctum's default is never); `lastUsedAt` is written at most
 *   once a minute.
 * - Revocable one by one; all are revoked by a password reset.
 * - Never created while an admin impersonates (a token would outlive the impersonation), and only
 *   after a recent password confirmation (a session cookie alone cannot mint a lasting credential).
 *
 * @module
 */
import { isAbility } from '../config.ts'
import { type AuthDeps, emit, requireFeature } from '../core/deps.ts'
import {
  assertNotImpersonating,
  epochOf,
  requireActive,
  requireRecentConfirmation,
} from '../core/sessions.ts'
import { newId } from '../crypto/random.ts'
import { AuthError } from '../errors.ts'
import type { AuthRequest } from '../ports/cookies.ts'
import type { TokenRecord, UserRecord } from '../ports/store.ts'
import {
  createPersonalAccessToken,
  parseBearer,
  parsePersonalAccessToken,
} from '../tokens/formats.ts'

/** A token as listed in settings (never the secret). */
export interface TokenView {
  readonly id: string
  readonly name: string
  readonly abilities: readonly string[]
  readonly createdAt: number
  readonly lastUsedAt: number | null
  readonly expiresAt: number | null
  /** The one team the token may act in, or `null`: no team (every token made before 0.5.3). */
  readonly teamId: string | null
}

/** The team a new token is bound to, and the membership (its random membership id) it holds. */
export interface TokenTeamBinding {
  readonly teamId: string
  /** `team_members.membership_id` of the membership the token is bound through (auth#32). */
  readonly membershipId: string
}

/** A request authenticated by a bearer token. */
export interface TokenAuthentication {
  readonly user: UserRecord
  readonly token: TokenView
  /**
   * The membership id the token was bound through (`team_members.membership_id`, auth#32), or
   * `null` (unbound, or bound before the auth#32 migration: such a token acts in no team). The
   * token acts in its team only while the member's current row has this id (a removed and
   * re-added member has a new one).
   */
  readonly teamMembershipId: string | null
  /**
   * @deprecated Since auth#32 nothing compares it (see {@link teamMembershipId}): the legacy
   * `team_members.seq` binding of a token made by 0.5.3 to 0.5.7, or `null`.
   */
  readonly teamMemberSeq: number | null
  /** Does the token carry `ability`? (The policy must ALSO allow it.) */
  can(ability: string): boolean
  /**
   * The patterns this token may use NOW: its own abilities narrowed by the app's current allowed
   * patterns ({@link intersectAbilities}). `can(x)` is exactly `abilityGranted(effective, x)`. The
   * provider puts this list on the actor (`Actor.permissions`) as the token's ceiling.
   */
  readonly effective: readonly string[]
}

/** Personal access token operations (feature `tokens`). */
export interface TokenService {
  /**
   * Create a token; the plain text is returned once and never again.
   *
   * @example
   * ```ts
   * const { plainText } = await auth.tokens.create(req, { name: 'CI', abilities: ['post.view'] })
   * ```
   */
  create(
    req: AuthRequest,
    input: {
      readonly name: unknown
      readonly abilities?: unknown
      readonly expiresInDays?: unknown
    },
  ): Promise<{ readonly plainText: string; readonly token: TokenView }>
  list(req: AuthRequest): Promise<readonly TokenView[]>
  revoke(req: AuthRequest, input: { readonly id: unknown }): Promise<void>
  /**
   * Authenticate an `Authorization` header value; `undefined` for anything invalid, expired or
   * revoked (the guard answers 401 without saying which).
   *
   * @example
   * ```ts
   * const auth = await tokens.authenticate(request.headers.get('authorization'))
   * if (!auth?.can('post.create')) return problem(403)
   * ```
   */
  authenticate(authorization: unknown): Promise<TokenAuthentication | undefined>
}

/**
 * Does the ability list grant `ability`? `*` grants everything; `post.*` grants `post.view` and
 * `post.comment.create`; otherwise the match is exact.
 */
export function abilityGranted(abilities: readonly string[], ability: string): boolean {
  return abilities.some(
    (a) => a === '*' || a === ability || (a.endsWith('.*') && ability.startsWith(a.slice(0, -1))),
  )
}

/**
 * The patterns two ability lists both grant, as one list: `abilityGranted(result, x)` is true
 * exactly when `abilityGranted(a, x) && abilityGranted(b, x)`. For each pair the narrower pattern
 * wins (`*` with `post.*` is `post.*`; `post.*` with `post.view` is `post.view`); unrelated
 * patterns (`post.view` with `user.*`) give nothing.
 *
 * @example
 * intersectAbilities(['*'], ['post.*', 'user.view']) // ['post.*', 'user.view']
 * intersectAbilities(['post.view'], ['user.*'])       // []
 */
export function intersectAbilities(a: readonly string[], b: readonly string[]): string[] {
  const out = new Set<string>()
  for (const x of a)
    for (const y of b) {
      if (abilityGranted([x], y)) out.add(y)
      else if (abilityGranted([y], x)) out.add(x)
    }
  return [...out]
}

/** A token as listed (never its digest). */
export const tokenView = (t: TokenRecord): TokenView => ({
  id: t.id,
  name: t.name,
  abilities: t.abilities,
  createdAt: t.createdAt,
  lastUsedAt: t.lastUsedAt,
  expiresAt: t.expiresAt,
  teamId: t.teamId ?? null,
})

const DAY = 24 * 60 * 60 * 1000
const TOUCH_EVERY_MS = 60_000

/**
 * Control characters (C0, DEL, C1) and bidirectional overrides: a token name is shown in settings
 * screens and printed by `node strut auth:token:list`, where such characters could rewrite the
 * operator's terminal or reorder what a reader sees.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: the point is to find them.
const UNSAFE_NAME_CHARACTER = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/

/** What a new token is made from (unchecked: it comes from a request body or a CLI flag). */
export interface TokenInput {
  readonly name: unknown
  readonly abilities?: unknown
  readonly expiresInDays?: unknown
}

/**
 * Check a token request and store the new token for `userId`: the one place both the settings
 * route and the operator's `auth:token:create` make tokens, so they keep the same rules (name
 * 1-100 characters, abilities within the app's allowed patterns, expiry within
 * `tokens.maxExpiryDays`). Emits `token.created`. The plain text is returned once and never
 * stored. `team` (already checked by the caller: a membership the user holds now) binds the token
 * to that one team and that membership row; the settings route never passes one, so tokens made
 * there reach no team. `credentialsEpoch` is the epoch the token is issued under (the session's
 * for the settings route, the user row's for the operator): it works only while that is the
 * user's current epoch.
 *
 * @example
 * const { plainText } = await mintToken(deps, undefined, user.id, { name: 'CI' }, null, epochOf(user))
 */
export async function mintToken(
  deps: AuthDeps,
  req: AuthRequest | undefined,
  userId: string,
  input: TokenInput,
  team: TokenTeamBinding | null,
  credentialsEpoch: number,
): Promise<{ readonly plainText: string; readonly token: TokenView }> {
  const { tokens } = deps.config
  if (
    typeof input.name !== 'string' ||
    input.name.trim().length < 1 ||
    input.name.trim().length > 100 ||
    UNSAFE_NAME_CHARACTER.test(input.name)
  )
    throw new AuthError('validation_failed', { issues: [{ field: 'name', code: 'invalid' }] })
  const abilities = parseAbilities(tokens.abilities, input.abilities)
  if (abilities.length === 0)
    throw new AuthError('validation_failed', {
      issues: [{ field: 'abilities', code: 'required' }],
    })
  let lifetime = tokens.defaultExpiryMs
  if (input.expiresInDays !== undefined) {
    const days = input.expiresInDays
    if (
      typeof days !== 'number' ||
      !Number.isInteger(days) ||
      days < 1 ||
      days * DAY > tokens.maxExpiryMs
    )
      throw new AuthError('validation_failed', {
        issues: [{ field: 'expiresInDays', code: 'invalid' }],
      })
    lifetime = days * DAY
  }
  const plainText = createPersonalAccessToken(tokens.prefix)
  const now = deps.clock.now()
  const record: TokenRecord = {
    id: newId(),
    userId,
    name: input.name.trim(),
    digest: deps.keys.digest('personal-access-token', plainText),
    abilities,
    createdAt: now,
    lastUsedAt: null,
    expiresAt: now + lifetime,
    ...(team !== null ? { teamId: team.teamId, teamMembershipId: team.membershipId } : {}),
    credentialsEpoch,
  }
  await deps.store.addToken(record)
  await emit(deps, req, { type: 'token.created', userId, tokenId: record.id })
  return { plainText, token: tokenView(record) }
}

/** The requested abilities, each covered by an allowed pattern (`post.*` needs `*` or `post.*`). */
function parseAbilities(allowed: readonly string[], value: unknown): readonly string[] {
  // No abilities asked for: the token gets every pattern the app allows (Sanctum's `['*']`).
  if (value === undefined) return allowed
  if (!Array.isArray(value) || value.length === 0 || value.length > 50)
    throw new AuthError('validation_failed', {
      issues: [{ field: 'abilities', code: 'invalid' }],
    })
  const out: string[] = []
  for (const a of value) {
    if (typeof a !== 'string' || !isAbility(a) || !abilityGranted(allowed, a))
      throw new AuthError('validation_failed', {
        issues: [{ field: 'abilities', code: 'not_allowed' }],
      })
    if (!out.includes(a)) out.push(a)
  }
  return out
}

/** Build the {@link TokenService}. */
export function tokenService(deps: AuthDeps): TokenService {
  const { tokens } = deps.config
  const digest = (plain: string): string => deps.keys.digest('personal-access-token', plain)

  return {
    async create(req, input) {
      requireFeature(deps, 'apiTokens')
      const active = await requireActive(deps, req)
      assertNotImpersonating(active)
      // A token is a long-lived credential that outlives the session: minting one needs a recent
      // password confirmation, like every other new way into the account (step-up).
      requireRecentConfirmation(deps, active)
      // Issued under the SESSION's epoch, not a fresh read: a token minted by a request on a
      // session being revoked is retired with it.
      return mintToken(deps, req, active.user.id, input, null, epochOf(active.session))
    },

    async list(req) {
      requireFeature(deps, 'apiTokens')
      const active = await requireActive(deps, req)
      return (await deps.store.listTokens(active.user.id)).map(tokenView)
    },

    async revoke(req, input) {
      requireFeature(deps, 'apiTokens')
      const active = await requireActive(deps, req)
      assertNotImpersonating(active)
      // Someone else's token id answers exactly like an unknown one.
      if (typeof input.id !== 'string' || !(await deps.store.deleteToken(active.user.id, input.id)))
        throw new AuthError('not_found')
      await emit(deps, req, { type: 'token.revoked', userId: active.user.id, tokenId: input.id })
    },

    async authenticate(authorization) {
      if (!deps.config.features.apiTokens) return undefined
      const plain = parsePersonalAccessToken(parseBearer(authorization), tokens.prefix)
      if (plain === undefined) return undefined
      const record = await deps.store.findTokenByDigest(digest(plain))
      const now = deps.clock.now()
      if (!record || (record.expiresAt !== null && record.expiresAt <= now)) return undefined
      const user = await deps.store.findUserById(record.userId)
      // A token issued under an earlier credentials epoch was revoked with it (auth 0.5.7).
      if (!user || epochOf(record) !== epochOf(user)) return undefined
      if (record.lastUsedAt === null || now - record.lastUsedAt >= TOUCH_EVERY_MS)
        await deps.store.touchToken(record.id, now)
      const token = tokenView(record)
      // The token's own abilities AND the app's CURRENT allowed patterns: narrowing the config
      // narrows tokens issued before it, instead of grandfathering them.
      const can = (ability: string): boolean =>
        abilityGranted(record.abilities, ability) && abilityGranted(tokens.abilities, ability)
      const effective = Object.freeze(intersectAbilities(record.abilities, tokens.abilities))
      return Object.freeze({
        user,
        token,
        teamMembershipId: record.teamMembershipId ?? null,
        teamMemberSeq: record.teamMemberSeq ?? null,
        can,
        effective,
      })
    },
  }
}
