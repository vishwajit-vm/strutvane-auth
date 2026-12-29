/**
 * Trusted, server-side operations: seeders, CLI commands (`auth:user:create`, `tenant:create`) and
 * the identity-engine adapter's "as system" operations. Never exposed as routes: there is no
 * session and no rate limit here, so callers authorise the caller themselves.
 *
 * They keep every rule the request-facing services keep (email and password rules, roles from the
 * configured lists, unique slugs, the atomic last-owner guard) and emit the same audit events,
 * with no actor (`actorId: null`: the system did it).
 *
 * @module
 */
import { TEAM_OWNER_ROLE } from '../config.ts'
import { removeCredentials, removedAnything } from '../core/credentials.ts'
import { type AuthDeps, accountKey, emit, sendMail } from '../core/deps.ts'
import { epochOf } from '../core/sessions.ts'
import { removePasskey } from '../core/sign-in-methods.ts'
import { newId } from '../crypto/random.ts'
import { AuthError } from '../errors.ts'
import { parseEmail } from '../password/email.ts'
import { assertPasswordAllowed } from '../password/rules.ts'
import type { RemovedCredentials } from '../ports/mailer.ts'
import type {
  MemberRecord,
  OneTimePurpose,
  PasskeyRemoval,
  TeamRecord,
  UserRecord,
} from '../ports/store.ts'
import { createPersonalTeam, parseTeamName, parseTeamSlug } from './teams.ts'
import {
  mintToken,
  type TokenInput,
  type TokenTeamBinding,
  type TokenView,
  tokenView,
} from './tokens.ts'

/** The outcome of a membership change: `last-admin` when it would leave a team without an owner. */
export type MembershipOutcome = 'ok' | 'last-admin' | 'not-found'

/** A team member with their account, for rosters. */
export interface TeamMemberView {
  readonly member: MemberRecord
  readonly user: UserRecord
}

/**
 * What {@link SystemService.setPassword} did: `not-found` for an unknown user (nothing written),
 * else what was signed out or revoked with the change (names and counts only, never a secret).
 */
export type SetPasswordOutcome =
  | { readonly status: 'ok'; readonly user: UserRecord; readonly removed: RemovedCredentials }
  | { readonly status: 'not-found' }

/**
 * What {@link SystemService.resetSecondFactors} and {@link SystemService.signOutEverywhere} did:
 * `not-found` for an unknown user (nothing written); `no-way-in` when removing the second factors
 * would leave the account with no way to sign in (nothing written: set a password first); else
 * what was removed (names and counts only, never a secret).
 */
export type CredentialResetOutcome =
  | { readonly status: 'ok'; readonly user: UserRecord; readonly removed: RemovedCredentials }
  | { readonly status: 'not-found' }
  | { readonly status: 'no-way-in' }

/**
 * What an operator sees of an account before changing it (`node strut auth:recover`): which
 * ways in and second factors it holds, as facts and counts only, never a secret or a hash.
 */
export interface AccountSecurity {
  readonly user: UserRecord
  /** Global roles, sorted. */
  readonly roles: readonly string[]
  /** A password is set (whether password sign-in is on is the app's config). */
  readonly password: boolean
  /** A confirmed authenticator app (TOTP). */
  readonly twoFactor: boolean
  /** Registered passkeys. */
  readonly passkeys: number
}

/** Trusted, server-side operations for seeders and commands, never routes. */
export interface SystemService {
  /**
   * Create a user directly (seeders, `auth:user:create --password-env`). `email_taken` when the
   * address has an account; `validation_failed` / `weak_password` like sign-up.
   *
   * @example
   * ```ts
   * await auth.system.createUser({ name: 'Ada', email: 'ada@acme.test', password: process.env.ADMIN_PASSWORD, roles: ['admin'] })
   * ```
   */
  createUser(input: {
    readonly name: string
    readonly email: string
    readonly password?: string
    readonly roles?: readonly string[]
    readonly verified?: boolean
  }): Promise<UserRecord>
  /**
   * The account with this email (normalised first), or `undefined`.
   *
   * @example
   * const ada = await auth.system.findUserByEmail('Ada@Acme.test')
   */
  findUserByEmail(email: unknown): Promise<UserRecord | undefined>
  /**
   * Replace a user's global roles (outside teams). Each role must be a global role of the app
   * (`owner`, the reserved team role, never is).
   * Emits `role.assigned` for every role the user did not hold before.
   *
   * @example
   * await auth.system.setRoles(ada.id, ['admin'])
   */
  setRoles(userId: string, roles: readonly string[]): Promise<void>
  /**
   * The users holding the global role `role`, ordered by id (`node strut auth:recover` lists the
   * platform admins with it, RFC-0030 §5.4). `undefined` when the store can't list by role (a
   * custom store without `listUserIdsWithRole`); a role the app doesn't define holds nobody.
   *
   * @example
   * const admins = await auth.system.usersWithRole('admin')
   */
  usersWithRole(role: string): Promise<readonly UserRecord[] | undefined>
  /**
   * Remove a user's second factors so they can enroll again (`node strut auth:recover
   * --reset-2fa`): TOTP secret, recovery codes and every passkey. Because those factors may be in
   * someone else's hands, it also ends every session and personal access token, outstanding link
   * and remembered device: the same list a password reset removes (`removeCredentials` with
   * `secondFactors`, the one helper every recovery path uses). The owner is mailed what was
   * removed (`credentials-removed`).
   *
   * Never leaves an account with no way in: when, after the reset, the account would have neither
   * a usable password (password sign-in on and a password set) nor email links, it answers
   * `no-way-in` and changes nothing. Set a password first (`setPassword`), then reset.
   *
   * @example
   * ```ts
   * await auth.system.setPassword({ userId: ada.id, password: process.env.NEW_PASSWORD })
   * const outcome = await auth.system.resetSecondFactors(ada.id) // { status: 'ok', removed }
   * ```
   */
  resetSecondFactors(userId: string): Promise<CredentialResetOutcome>
  /**
   * The facts an operator needs about an account before changing it: roles, whether a password
   * is set, whether two-factor is on, how many passkeys (`undefined` for an unknown user).
   *
   * @example
   * const view = await auth.system.accountSecurity(ada.id) // { password: true, twoFactor: true, passkeys: 1, … }
   */
  accountSecurity(userId: string): Promise<AccountSecurity | undefined>
  /**
   * Sign a user out everywhere (`node strut auth:recover --sign-out`): every session (remembered
   * ones too), personal access token, outstanding reset and email link and remembered device.
   * Password, passkeys and TOTP stay. The owner is mailed what was removed when anything was.
   *
   * @example
   * const outcome = await auth.system.signOutEverywhere(ada.id)
   */
  signOutEverywhere(userId: string): Promise<CredentialResetOutcome>
  /**
   * A user's global roles (sorted).
   *
   * @example
   * const roles = await auth.system.rolesOf(ada.id) // ['admin']
   */
  rolesOf(userId: string): Promise<readonly string[]>
  /**
   * Create a team owned by `ownerId` (who becomes its `owner`). `validation_failed` for a bad name
   * or slug, a taken slug, or an unknown owner.
   *
   * @example
   * const acme = await auth.system.createTeam({ name: 'Acme', slug: 'acme', ownerId: ada.id })
   */
  createTeam(input: {
    readonly name: unknown
    readonly slug?: unknown
    readonly ownerId: string
  }): Promise<TeamRecord>
  /**
   * The team with this slug, or `undefined` (an invalid slug is simply not found).
   *
   * @example
   * const acme = await auth.system.findTeamBySlug('acme')
   */
  findTeamBySlug(slug: unknown): Promise<TeamRecord | undefined>
  /**
   * A team by id (`undefined` for an unknown or malformed id).
   *
   * @example
   * const acme = await auth.system.findTeam(teamId)
   */
  findTeam(id: unknown): Promise<TeamRecord | undefined>
  /**
   * Add a member or replace their role (idempotent). The role must be a team role of the app.
   * The last-owner guard is atomic: demoting the only owner answers `last-admin` and changes
   * nothing. `not-found` for an unknown team or user.
   *
   * @example
   * await auth.system.setMember({ teamId: acme.id, userId: bob.id, role: 'member' })
   */
  setMember(input: {
    readonly teamId: string
    readonly userId: string
    readonly role: unknown
  }): Promise<MembershipOutcome>
  /**
   * Remove a membership (`ok` when it is gone, also when there was none). The only owner cannot
   * be removed (`last-admin`).
   *
   * @example
   * await auth.system.removeMember({ teamId: acme.id, userId: bob.id })
   */
  removeMember(input: {
    readonly teamId: string
    readonly userId: string
  }): Promise<MembershipOutcome>
  /**
   * Every member of a team with their account (an unknown team has no members).
   *
   * @example
   * const roster = await auth.system.listMembers(acme.id)
   */
  listMembers(teamId: string): Promise<readonly TeamMemberView[]>
  /**
   * Remove everything auth keeps for a user whose `users` row was deleted: sessions, personal
   * access tokens, passkeys, recovery codes, outstanding links and devices, team memberships and
   * global roles. Idempotent. The app provider runs it (or `deleteUserAuthRows` on SQL stores)
   * from the framework's delete hook, so no row of a deleted account outlives it: an integer id
   * the database hands out again must not inherit a former account's sessions or passkeys.
   *
   * @example
   * await auth.system.forgetUser(deletedUserId)
   */
  forgetUser(userId: string): Promise<void>
  /**
   * Remove one of a user's passkeys from the server (support tooling, seeders). Operators get the
   * same "keep a way to sign in" guard as the user's own settings by default (auth#35):
   * `last-sign-in-method` (nothing removed) when it is the account's last way in. An operator who
   * means it passes `allowLastSignInMethod: true` explicitly, for example for a lost or
   * compromised device: still under the same per-user lock, answered `ok-last` when it was the
   * last way in, so the operator knows to give the user a way back (`setPassword`, or a password
   * reset). `ok` when another way in remains, `not-found` when the user holds no passkey with that
   * id. Emits `passkey.removed` for `ok` and `ok-last` (no actor: the system did it).
   *
   * @example
   * ```ts
   * const outcome = await auth.system.removePasskey({ userId: ada.id, passkeyId })
   * if (outcome === 'last-sign-in-method') {
   *   const forced = await auth.system.removePasskey({ userId: ada.id, passkeyId, allowLastSignInMethod: true })
   *   // forced === 'ok-last': give Ada a way back, e.g. node strut auth:user:password
   * }
   * ```
   */
  removePasskey(input: {
    readonly userId: string
    readonly passkeyId: string
    readonly allowLastSignInMethod?: boolean
  }): Promise<PasskeyRemoval>
  /**
   * Set a user's password from the server (`node strut auth:user:password`): an operator who can
   * already run code next to the database, for example the developer whose first admin got a
   * one-time password they never saw. No current password and no rate limit (no client is
   * involved); the caller authorises the caller.
   *
   * Same password rules as sign-up (`weak_password` / `validation_failed`, checked BEFORE anything
   * is read or written). Then, like a password change: every session (remembered ones too),
   * personal access token, outstanding reset and email link and remembered device is revoked
   * FIRST, the new hash is written LAST (fail closed: a failure part-way never leaves the new
   * password next to a live old session), a password lockout on the account is lifted, and
   * `password.changed` (`via: 'system'`) is emitted and the owner mailed what was removed.
   * Passkeys and TOTP stay: the operator knows the new password too, so the second factor still
   * has to stand behind it.
   *
   * @example
   * ```ts
   * const ada = await auth.system.findUserByEmail('ada@acme.test')
   * if (ada) await auth.system.setPassword({ userId: ada.id, password: process.env.NEW_PASSWORD })
   * ```
   */
  setPassword(input: {
    readonly userId: string
    readonly password: unknown
  }): Promise<SetPasswordOutcome>
  /**
   * Create a personal access token for a user from the server (`node strut auth:token:create`):
   * an operator who can already run code next to the database, like Sanctum's `createToken` from
   * tinker. Same rules as the settings route (name, abilities within `tokens.abilities`, expiry
   * within `tokens.maxExpiryDays`) but without the session, the password confirmation and the
   * rate limit (no client is involved; the caller authorises the caller). The plain text is
   * returned ONCE; only its keyed digest is stored. `not_found` for an unknown user or with
   * `apiTokens` off.
   *
   * `teamId` binds the token to one team the user belongs to NOW (checked here, and again on
   * every request): only such a token reaches team data, and only that team's. Without it the
   * token reaches no team. A team the user is not in, an unknown id, or teams off is
   * `validation_failed` on `team`, the same answer for each.
   *
   * @example
   * ```ts
   * const { plainText } = await auth.system.createToken({ userId: ada.id, name: 'Nightly export' })
   * const ci = await auth.system.createToken({ userId: ada.id, name: 'CI', teamId: acme.id })
   * ```
   */
  createToken(
    input: TokenInput & { readonly userId: string; readonly teamId?: unknown },
  ): Promise<{ readonly plainText: string; readonly token: TokenView }>
  /**
   * A user's tokens as listed in settings (never a secret or digest). `not_found` with
   * `apiTokens` off.
   *
   * @example
   * const tokens = await auth.system.listTokens(ada.id)
   */
  listTokens(userId: string): Promise<readonly TokenView[]>
  /**
   * Revoke one of a user's tokens; `false` when the user holds no token with that id (someone
   * else's token id answers the same). Emits `token.revoked`.
   *
   * @example
   * await auth.system.revokeToken({ userId: ada.id, tokenId })
   */
  revokeToken(input: { readonly userId: string; readonly tokenId: string }): Promise<boolean>
}

/** A team id as the engine writes them (UUID). */
const TEAM_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/** Every one-time purpose (a deleted user keeps none of them). */
const ONE_TIME_PURPOSES: readonly OneTimePurpose[] = [
  'password-reset',
  'email-link',
  'trusted-device',
  'webauthn-registration',
  'webauthn-authentication',
  'registration',
]

const invalid = (field: string): AuthError =>
  new AuthError('validation_failed', { issues: [{ field, code: 'invalid' }] })

/** Build the {@link SystemService}. */
export function systemService(deps: AuthDeps): SystemService {
  /** A global role (platform) or a team role, from the configured lists only. */
  const parseRole = (role: unknown, field: string, scope: 'global' | 'team'): string => {
    const allowed = scope === 'global' ? deps.config.roles : deps.config.tenantRoles
    if (typeof role !== 'string' || !allowed.includes(role)) throw invalid(field)
    return role
  }

  const setRoles = async (userId: string, roles: readonly string[]): Promise<void> => {
    const wanted = [...new Set(roles.map((r) => parseRole(r, 'roles', 'global')))]
    const before = new Set(await deps.store.listUserRoles(userId))
    await deps.store.setUserRoles(userId, wanted)
    for (const role of wanted)
      if (!before.has(role)) await emit(deps, undefined, { type: 'role.assigned', userId, role })
  }

  /** A user by id; `undefined` for an unknown or malformed id (nothing is read for it). */
  const userById = async (userId: unknown): Promise<UserRecord | undefined> =>
    typeof userId === 'string' && userId.length > 0 && userId.length <= 64
      ? deps.store.findUserById(userId)
      : undefined

  /** Tell the owner what an operator removed (only when something was). */
  const mailRemoved = (user: UserRecord, removed: RemovedCredentials): void => {
    if (removedAnything(removed))
      sendMail(deps, { kind: 'credentials-removed', to: user.email, userId: user.id, removed })
  }

  return {
    async createUser(input) {
      const email = parseEmail(input.email)
      if (email === undefined) throw invalid('email')
      const name = typeof input.name === 'string' ? input.name.trim() : ''
      if (name.length < 1 || name.length > 200) throw invalid('name')
      const password =
        input.password === undefined
          ? undefined
          : await assertPasswordAllowed(input.password, {
              min: deps.config.passwords.min,
              max: deps.config.passwords.max,
              check: deps.passwordCheck,
              onUnknown: deps.passwordCheckOnUnknown,
              logger: deps.logger,
            })
      for (const role of input.roles ?? []) parseRole(role, 'roles', 'global')
      const now = deps.clock.now()
      const created = await deps.store.createUser({
        id: newId(),
        email,
        name,
        passwordHash: password === undefined ? null : await deps.hasher.hash(password),
        emailVerifiedAt: input.verified === true ? now : null,
        twoFactorSecret: null,
        twoFactorConfirmedAt: null,
        twoFactorLastStep: null,
        currentTeamId: null,
        createdAt: now,
      })
      if (!created) throw new AuthError('email_taken')
      if (input.roles) await setRoles(created.id, input.roles)
      if (deps.config.features.teams && deps.config.teams.personal) {
        await createPersonalTeam(deps, undefined, created)
        return (await deps.store.findUserById(created.id)) ?? created
      }
      return created
    },

    async findUserByEmail(value) {
      const email = parseEmail(value)
      return email === undefined ? undefined : deps.store.findUserByEmail(email)
    },

    setRoles,

    async usersWithRole(role) {
      const ids = await deps.store.listUserIdsWithRole?.(role)
      if (ids === undefined) return undefined
      const users: UserRecord[] = []
      for (const id of ids) {
        const user = await deps.store.findUserById(id)
        if (user) users.push(user)
      }
      return users
    },

    async resetSecondFactors(userId) {
      const user = await userById(userId)
      if (!user) return { status: 'not-found' }
      // The ways in that survive the reset: a usable password, or email links (every account
      // can always get one). Passkeys are being removed, so they don't count.
      const { features } = deps.config
      if (!features.emailLink && !(features.password && user.passwordHash !== null))
        return { status: 'no-way-in' }
      const removed = await removeCredentials(deps, undefined, user, { secondFactors: true })
      mailRemoved(user, removed)
      return { status: 'ok', user, removed }
    },

    async accountSecurity(userId) {
      const user = await userById(userId)
      if (!user) return undefined
      return Object.freeze({
        user,
        roles: Object.freeze([...(await deps.store.listUserRoles(user.id))].sort()),
        password: user.passwordHash !== null,
        twoFactor: user.twoFactorConfirmedAt !== null,
        passkeys: (await deps.store.listPasskeys(user.id)).length,
      })
    },

    async signOutEverywhere(userId) {
      const user = await userById(userId)
      if (!user) return { status: 'not-found' }
      const removed = await removeCredentials(deps, undefined, user, { secondFactors: false })
      mailRemoved(user, removed)
      return { status: 'ok', user, removed }
    },

    rolesOf: (userId) => deps.store.listUserRoles(userId),

    async createTeam(input) {
      const team: TeamRecord = {
        id: newId(),
        name: parseTeamName(input.name),
        slug: parseTeamSlug(input.slug),
        personal: false,
        createdAt: deps.clock.now(),
      }
      if (!(await deps.store.findUserById(input.ownerId))) throw invalid('ownerId')
      if (
        !(await deps.store.createTeam(team, {
          teamId: team.id,
          userId: input.ownerId,
          role: TEAM_OWNER_ROLE,
        }))
      )
        throw new AuthError('validation_failed', { issues: [{ field: 'slug', code: 'taken' }] })
      await emit(deps, undefined, { type: 'team.created', userId: input.ownerId, teamId: team.id })
      return team
    },

    async findTeam(id) {
      return typeof id === 'string' && TEAM_ID.test(id) ? await deps.store.findTeam(id) : undefined
    },

    async findTeamBySlug(value) {
      try {
        const slug = parseTeamSlug(value)
        return slug === null ? undefined : await deps.store.findTeamBySlug(slug)
      } catch (error) {
        if (error instanceof AuthError) return undefined
        throw error
      }
    },

    async setMember(input) {
      const role = parseRole(input.role, 'role', 'team')
      const [team, user] = await Promise.all([
        deps.store.findTeam(input.teamId),
        deps.store.findUserById(input.userId),
      ])
      if (!team || !user) return 'not-found'
      const existing = await deps.store.findMember(team.id, user.id)
      let outcome: MembershipOutcome = 'ok'
      if (existing) outcome = await deps.store.changeMemberRole(team.id, user.id, role)
      else await deps.store.putMember({ teamId: team.id, userId: user.id, role })
      if (outcome === 'ok')
        await emit(deps, undefined, {
          type: 'team.member.changed',
          userId: user.id,
          teamId: team.id,
          memberId: user.id,
          role,
        })
      return outcome
    },

    async removeMember(input) {
      // The membership and its team-bound tokens end together, in one store transaction (B-19):
      // adding the user back later never revives a token (they are also tied to the membership
      // row, see native.ts). A failure changes nothing and the caller can retry.
      const outcome = await deps.store.removeMemberWithTokens(input.teamId, input.userId)
      // Already gone (removed elsewhere, or by an older version that deleted tokens separately):
      // finish the cleanup, idempotently.
      if (outcome === 'not-found') await deps.store.deleteTeamTokens(input.userId, input.teamId)
      if (outcome === 'ok')
        await emit(deps, undefined, {
          type: 'team.member.changed',
          userId: input.userId,
          teamId: input.teamId,
          memberId: input.userId,
          role: null,
        })
      // Gone already is the goal reached (idempotent for seeders and retries).
      return outcome === 'not-found' ? 'ok' : outcome
    },

    async forgetUser(userId) {
      if (typeof userId !== 'string' || userId.length === 0 || userId.length > 64)
        throw invalid('userId')
      await deps.store.deleteUserSessions(userId)
      await deps.store.deleteUserTokens(userId)
      for (const p of await deps.store.listPasskeys(userId))
        await deps.store.deletePasskey(userId, p.id)
      await deps.store.replaceRecoveryCodes(userId, [])
      for (const purpose of ONE_TIME_PURPOSES) await deps.store.deleteUserOneTime(userId, purpose)
      // Membership rows go without the last-owner guard: the account no longer exists.
      for (const m of await deps.store.listUserTeams(userId))
        await deps.store.removeMember(m.teamId, userId)
      await deps.store.setUserRoles(userId, [])
    },

    async removePasskey(input) {
      if (
        typeof input.userId !== 'string' ||
        typeof input.passkeyId !== 'string' ||
        input.userId.length === 0 ||
        input.userId.length > 64
      )
        return 'not-found'
      const outcome = await removePasskey(deps, input.userId, input.passkeyId, {
        allowLast: input.allowLastSignInMethod === true,
      })
      if (outcome === 'ok' || outcome === 'ok-last')
        await emit(deps, undefined, {
          type: 'passkey.removed',
          userId: input.userId,
          passkeyId: input.passkeyId,
        })
      return outcome
    },

    async setPassword(input) {
      const password = await assertPasswordAllowed(input.password, {
        min: deps.config.passwords.min,
        max: deps.config.passwords.max,
        check: deps.passwordCheck,
        onUnknown: deps.passwordCheckOnUnknown,
        logger: deps.logger,
      })
      if (typeof input.userId !== 'string' || input.userId.length === 0 || input.userId.length > 64)
        return { status: 'not-found' }
      const user = await deps.store.findUserById(input.userId)
      if (!user) return { status: 'not-found' }
      // Hash before revoking: scrypt is the slow part, and a hashing failure then changes nothing.
      const hash = await deps.hasher.hash(password)
      const removed = await removeCredentials(deps, undefined, user, {
        secondFactors: false,
        userPatch: { passwordHash: hash },
      })
      // The lockout guards the OLD password against guessing; the account owner must be able to
      // sign in with the new one now (a password reset lifts it too).
      await deps.lockout.succeed(`login:${accountKey(deps, user.email)}`)
      await emit(deps, undefined, { type: 'password.changed', userId: user.id, via: 'system' })
      sendMail(deps, {
        kind: 'password-changed',
        to: user.email,
        userId: user.id,
        via: 'system',
        removed,
      })
      return { status: 'ok', user, removed }
    },

    async createToken(input) {
      if (!deps.config.features.apiTokens) throw new AuthError('not_found')
      const user =
        typeof input.userId === 'string' ? await deps.store.findUserById(input.userId) : undefined
      if (!user) throw new AuthError('not_found')
      let team: TokenTeamBinding | null = null
      if (input.teamId !== undefined) {
        const id = typeof input.teamId === 'string' ? input.teamId.trim().toLowerCase() : ''
        const member =
          deps.config.features.teams && TEAM_ID.test(id)
            ? await deps.store.findMember(id, user.id)
            : undefined
        const notMember = () =>
          new AuthError('validation_failed', { issues: [{ field: 'team', code: 'not_member' }] })
        if (!member || !(await deps.store.findTeam(id))) throw notMember()
        // The token holds the membership's random id (auth#32). A row made before the migration
        // has none yet: the store gives it one now (atomically; a store without the column
        // rejects, which the admin API turns into "run the migration"). A store that cannot give
        // one leaves the token unbindable (fail closed), never bound to nothing.
        const membershipId =
          member.membershipId ?? (await deps.store.ensureMembershipId?.(id, user.id))
        // `undefined` from the store: the membership went away meanwhile (not a member), or its
        // row holds no usable id (say a hand-imported value): unbindable, never "not a member".
        if (
          membershipId === undefined &&
          deps.store.ensureMembershipId !== undefined &&
          !(await deps.store.findMember(id, user.id))
        )
          throw notMember()
        if (typeof membershipId !== 'string' || membershipId === '')
          throw new AuthError('validation_failed', {
            issues: [{ field: 'team', code: 'membership_id_missing' }],
          })
        team = { teamId: id, membershipId }
      }
      return mintToken(deps, undefined, user.id, input, team, epochOf(user))
    },

    async listTokens(userId) {
      if (!deps.config.features.apiTokens) throw new AuthError('not_found')
      return (await deps.store.listTokens(userId)).map(tokenView)
    },

    async revokeToken(input) {
      if (!deps.config.features.apiTokens) throw new AuthError('not_found')
      if (!(await deps.store.deleteToken(input.userId, input.tokenId))) return false
      await emit(deps, undefined, {
        type: 'token.revoked',
        userId: input.userId,
        tokenId: input.tokenId,
      })
      return true
    },

    async listMembers(teamId) {
      const members = await deps.store.listMembers(teamId)
      const out: TeamMemberView[] = []
      for (const member of members) {
        const user = await deps.store.findUserById(member.userId)
        if (user) out.push({ member, user })
      }
      return out
    },
  }
}
