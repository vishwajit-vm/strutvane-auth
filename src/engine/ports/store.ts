/**
 * The storage port: the only way the auth core reads or writes persistent state.
 *
 * The framework implements it on its ORM (spike 11) over the app's own migrations; this spike ships
 * an in-memory store and a real SQLite store (`node:sqlite`) that pass the same tests.
 *
 * Rules every implementation must keep (the store contract test checks them):
 * - **Secrets are never stored raw.** Every token-like column holds a keyed digest (`digest`), the
 *   TOTP secret holds AES-GCM ciphertext. The core does the hashing; the store only compares.
 * - **Single-use is atomic.** `consumeOneTime`, `consumeRecoveryCode`, `consumeInvitation`,
 *   `advanceTotpStep` and `advancePasskeyCounter` must succeed for exactly one of two concurrent
 *   callers (SQL: `DELETE … RETURNING` / a conditional `UPDATE`).
 * - **Guards are atomic.** `changeMemberRole` decides "would this leave the team without an
 *   admin?" and `deletePasskeyKeepingSignIn` "does the user keep another way to sign in?" from
 *   rows they have LOCKED (SQL: `SELECT … FOR UPDATE` on the team or user row, then on every row
 *   the decision reads; SQLite: the database write lock), never from a plain read followed by a
 *   write (CONSISTENCY #117, auth#35). Locking reads see the latest commit at every isolation
 *   level; a plain read under REPEATABLE READ or SERIALIZABLE sees the transaction's older
 *   snapshot, and two writers could both pass. Where the database reports a serialization
 *   conflict or picks the guard as a deadlock victim instead (PostgreSQL `40001`/`40P01`,
 *   MySQL/MariaDB `ER_LOCK_DEADLOCK`, auth#38), the store retries the whole transaction (it is
 *   idempotent) a few times, then fails closed with the error. Every future operation that takes
 *   a way to sign in away (unlinking a social account, RFC-0025) must lock the same user row.
 * - **Call the guards outside an app transaction.** Outside one, the guard owns its transaction
 *   and retries it. Inside one:
 *   - the MySQL/MariaDB store runs it once and the error goes up: a deadlock there rolls back the
 *     WHOLE outer transaction, so a repeat would run outside any transaction, without its locks.
 *     The app must stop writing in that transaction and retry the whole of it, on
 *     `ER_LOCK_DEADLOCK` (1213) or, until framework#65 is fixed, `ER_SP_DOES_NOT_EXIST` (1305),
 *     which is what surfaces today when the framework's savepoint rollback fails after the deadlock;
 *   - the PostgreSQL store may retry inside the app's savepoint. That is safe: PostgreSQL rolls
 *     back to the savepoint and keeps the outer transaction and its locks, so the retry still runs
 *     inside it (under REPEATABLE READ or SERIALIZABLE it usually fails again and the error goes
 *     up after the last attempt).
 *   - Open transactions with the connection's `transaction()`, never a raw `BEGIN` (for example
 *     inside `db.session()`): only transactions it opened are seen by `inTransaction()`.
 * - **Other multi-statement writes retry too** (MySQL/MariaDB, auth#40): `consumeOneTime`,
 *   `consumeInvitation`, `setUserRoles`, `replaceRecoveryCodes`, `createTeam`, `renameTeamRole`
 *   and the shared counter's `increment` also run as one transaction that InnoDB can pick as a
 *   deadlock victim. Each one only writes its own rows and decides from what it reads inside the
 *   attempt, so the store retries it as a whole like the guards, with the same limits and the same
 *   rule: outside an app transaction only. `bumpCredentialsEpoch` (one row lock, so not a victim
 *   on its own) runs in the same helper, so every MySQL store transaction follows one rule.
 * - **Emails arrive normalized** (`normalizeEmail`); compare them byte for byte (MySQL: a binary
 *   collation, review F-08).
 * - Times are epoch milliseconds.
 * - **Unknown enum values fail closed.** A row whose `state` (or a one-time `purpose`) is not one
 *   of the known values must throw, never map to a default (an unknown state read as `active` signs
 *   in a pending two-factor session).
 * - **Except a session's `method`** (auth#36): it only says how the user signed in, for the
 *   sessions list and `state()`, and nothing grants anything because of it. A value this version
 *   does not know (written by a newer auth, then rolled back) reads as `'unknown'`, never as one of
 *   the known methods, and the store logs ONE warning per value through the logger it was given
 *   (never `console`). Throwing would sign out every session a newer version created.
 *
 * @module
 */
import type { SessionMethod } from './events.ts'

/** A user row. */
export interface UserRecord {
  readonly id: string
  readonly email: string
  readonly name: string
  /** A PHC-style hash, or `null` for passwordless accounts (email link / passkey only). */
  readonly passwordHash: string | null
  readonly emailVerifiedAt: number | null
  /** AES-256-GCM ciphertext of the TOTP secret (bound to the user id), or `null`. */
  readonly twoFactorSecret: string | null
  /** Set once the user proved the authenticator works; 2FA is enforced only after that. */
  readonly twoFactorConfirmedAt: number | null
  /** The last TOTP time step accepted (replay protection), or `null`. */
  readonly twoFactorLastStep: number | null
  readonly currentTeamId: string | null
  readonly createdAt: number
  /**
   * The credentials epoch (`users.credentials_epoch`, auth 0.5.7): a counter raised every time the
   * account's credentials are revoked (a password change or reset, a second-factor reset, a
   * sign-out everywhere). Every session and token carries the epoch it was issued under and works
   * only while it still matches, so one a request already in flight issues on the old state is
   * dead on arrival. Absent (`undefined`) reads as 0: a store or database without the column.
   */
  readonly credentialsEpoch?: number
}

/** The fields {@link AuthStore.updateUser} may change. */
export type UserPatch = Partial<
  Pick<
    UserRecord,
    | 'name'
    | 'passwordHash'
    | 'emailVerifiedAt'
    | 'twoFactorSecret'
    | 'twoFactorConfirmedAt'
    | 'twoFactorLastStep'
    | 'currentTeamId'
  >
>

/** The state of a session row. A `two-factor` session is a guest to every guard (review F-09). */
export type SessionState = 'active' | 'two-factor'

/** A session row. The cookie holds the raw id; the row holds only its keyed digest (F-09). */
export interface SessionRecord {
  readonly digest: string
  readonly userId: string
  readonly state: SessionState
  readonly createdAt: number
  readonly lastSeenAt: number
  /** The absolute expiry; rotation never moves it later (only a new login does). */
  readonly expiresAt: number
  /** Idle timeout in ms for this session ("remember me" sessions get a longer one). */
  readonly idleMs: number
  readonly remember: boolean
  /** How the user proved who they are at sign-in (shown in the sessions list). */
  readonly method: SessionMethod
  /**
   * The text the store read when `method` is `'unknown'` (auth#36): a value a newer auth wrote.
   * Copies of the session (rotation, a second factor completing, impersonation) carry it, and the
   * store writes it back instead of the literal `'unknown'`, so the newer version reads its own
   * value again after a roll-forward. Never shown, never trusted, never compared.
   */
  readonly storedMethod?: string
  readonly passwordConfirmedAt: number | null
  /** The admin who is impersonating `userId`, or `null`. */
  readonly impersonatorId: string | null
  readonly ip: string | null
  readonly userAgent: string | null
  /** The user's credentials epoch when this session was issued (see {@link UserRecord}); absent = 0. */
  readonly credentialsEpoch?: number
}

/**
 * The fields {@link AuthStore.updateSession} may change. `credentialsEpoch` re-stamps the one
 * session a password change keeps (the user's own, which made the change).
 */
export type SessionPatch = Partial<
  Pick<SessionRecord, 'lastSeenAt' | 'passwordConfirmedAt' | 'credentialsEpoch'>
>

/** What a one-time secret is for. One table serves them all; `purpose` keeps them apart. */
export type OneTimePurpose =
  | 'password-reset'
  | 'email-link'
  | 'trusted-device'
  | 'webauthn-registration'
  | 'webauthn-authentication'
  /** Binds a registration to the browser that made it (CONSISTENCY #122). */
  | 'registration'

/** A single-use (or, for trusted devices, until-expiry) secret, stored as a keyed digest. */
export interface OneTimeRecord {
  readonly digest: string
  readonly purpose: OneTimePurpose
  readonly userId: string | null
  /** Small JSON-safe data (a challenge, a nonce digest). Never a raw secret. */
  readonly payload: Readonly<Record<string, string>>
  readonly createdAt: number
  readonly expiresAt: number
}

/** A WebAuthn credential row. */
export interface PasskeyRecord {
  readonly id: string
  readonly userId: string
  readonly name: string
  /** base64url credential id (unique across all users). */
  readonly credentialId: string
  /** COSE public key bytes, base64url. */
  readonly publicKey: string
  readonly counter: number
  readonly transports: readonly string[]
  readonly backedUp: boolean
  readonly createdAt: number
  readonly lastUsedAt: number | null
}

/**
 * A stored credential that signs a user in on its own, for the "keep a way to sign in" guard
 * (auth#35). The service passes the kinds that count under the app's config (a password counts
 * only with `features.password` on). A new kind (a linked social account, RFC-0025) is added
 * here, and every store must then say how it counts it: the stores key their checks by this
 * union, so a store that forgets one does not compile.
 */
export type SignInCredential = 'password' | 'passkey'

/**
 * What {@link AuthStore.deletePasskeyKeepingSignIn} did: `'ok'` removed it and another way in
 * remains; `'ok-last'` removed it although it was the last counted way in (only with
 * `allowLast`); `'not-found'` and `'last-sign-in-method'` changed nothing.
 */
export type PasskeyRemoval = 'ok' | 'ok-last' | 'not-found' | 'last-sign-in-method'

/** Options for {@link AuthStore.deletePasskeyKeepingSignIn}. */
export interface PasskeyRemovalOptions {
  /**
   * Remove it even when it is the last counted way in (an operator's explicit choice), still
   * under the same lock, and report that it was (`'ok-last'`).
   */
  readonly allowLast?: boolean
}

/** A personal access token row (Sanctum's `personal_access_tokens`). */
export interface TokenRecord {
  readonly id: string
  readonly userId: string
  readonly name: string
  readonly digest: string
  readonly abilities: readonly string[]
  readonly createdAt: number
  readonly lastUsedAt: number | null
  readonly expiresAt: number | null
  /**
   * The one team this token may act in (`personal_access_tokens.team_id`, added in 0.5.3), or
   * `null`/absent: no team at all. Stores write the column only for a bound token, so an app that
   * has not run the 0.5.3 migration keeps working with unbound tokens.
   */
  readonly teamId?: string | null
  /**
   * The membership id (`team_members.membership_id`) the token was bound through
   * (`personal_access_tokens.team_membership_id`, auth#32). The token acts in its team only while
   * the member's current row carries this SAME id: a member removed and added back gets a new
   * random id, so a token bound before the removal never comes back to life. `null`/absent on a
   * bound token (one bound before the migration) means the token acts in no team (fail closed).
   */
  readonly teamMembershipId?: string | null
  /**
   * @deprecated Since auth#32 never written and never compared: the `team_members.seq` that
   * 0.5.3 to 0.5.7 bound tokens to. Stores may still read it from old rows; nothing decides on it.
   */
  readonly teamMemberSeq?: number | null
  /** The user's credentials epoch when this token was issued (see {@link UserRecord}); absent = 0. */
  readonly credentialsEpoch?: number
}

/** A team row. */
export interface TeamRecord {
  readonly id: string
  readonly name: string
  /**
   * URL-safe unique handle (`acme`), used to pick the team from a subdomain (installer question
   * 12) and by seeders. `null` for personal teams and teams created without one.
   */
  readonly slug: string | null
  readonly personal: boolean
  readonly createdAt: number
}

/** A team membership row. */
export interface MemberRecord {
  readonly teamId: string
  readonly userId: string
  readonly role: string
  /**
   * The membership's own random id (`team_members.membership_id`, auth#32), set by the store when
   * it inserts the row and read back with it: a role change keeps it, a removal and re-add gives a
   * new one, and no two rows ever share one (unique index). Token team bindings compare it (B-19).
   * The engine never sets it: a store makes it (see `putMember`). `null`/absent (a row made
   * before the migration) binds nothing until {@link AuthStore.ensureMembershipId} gives it one.
   */
  readonly membershipId?: string | null | undefined
  /**
   * The row's key (`team_members.seq`), when the store reads it.
   *
   * @deprecated Since auth#32 nothing compares it: token bindings use {@link membershipId}.
   */
  readonly seq?: number | undefined
}

/** A team invitation row; the token is stored as a digest and bound to `email`. */
export interface InvitationRecord {
  readonly id: string
  readonly teamId: string
  readonly email: string
  readonly role: string
  readonly digest: string
  readonly invitedBy: string
  readonly createdAt: number
  readonly expiresAt: number
}

/** A token's id and owner (no secret, no digest). */
export interface TokenOwner {
  readonly id: string
  readonly userId: string
}

/** The ways in that count for {@link CredentialImpactInput} (the engine's switches). */
export interface WaysIn {
  readonly password: boolean
  readonly passkeys: boolean
  /** On: every account can sign in by a link to its email, so nobody is ever left without a way. */
  readonly emailLink: boolean
}

/** What a feature change is measured against. */
export interface CredentialImpactInput {
  /** The switches now, and after the change. */
  readonly before: WaysIn
  readonly after: WaysIn
  /** Tokens that expire at or before this instant (epoch ms) are not counted as live. */
  readonly now: number
}

/** Counts only: what turning features off would affect. */
export interface CredentialImpact {
  /** Users with a confirmed authenticator app (TOTP). */
  readonly twoFactorUsers: number
  /** Users with at least one passkey. */
  readonly passkeyUsers: number
  /** Users who can sign in with `before` and could not with `after`. */
  readonly strandedUsers: number
  /** Personal access tokens that have not expired. */
  readonly liveTokens: number
  readonly teams: number
  readonly teamMembers: number
}

/**
 * The storage port. See the module comment for the rules.
 *
 * @example
 * ```ts
 * const store: AuthStore = sqliteAuthStore(new DatabaseSync('auth.sqlite'))
 * const auth = createAuth({ store, ...ports })
 * ```
 */
export interface AuthStore {
  // Users
  /** Insert a user; resolves `undefined` when the email is already taken (unique index). */
  createUser(user: UserRecord): Promise<UserRecord | undefined>
  findUserById(id: string): Promise<UserRecord | undefined>
  findUserByEmail(email: string): Promise<UserRecord | undefined>
  updateUser(id: string, patch: UserPatch): Promise<void>
  /** Atomically set `twoFactorLastStep = step` only if it is null or lower. True if it moved. */
  advanceTotpStep(userId: string, step: number): Promise<boolean>
  /** Global roles (Laravel-style `user_roles`; names are defined in code). */
  listUserRoles(userId: string): Promise<readonly string[]>
  setUserRoles(userId: string, roles: readonly string[]): Promise<void>
  /**
   * The ids of the users holding the global role `role` (byte-exact match), ordered by id:
   * `node strut auth:recover` lists the platform admins with it (RFC-0030 §5.4).
   *
   * Optional in 0.5.x so a custom store written for an earlier 0.5 still compiles: without it the
   * admin list is unavailable (the command says so) and nothing else changes.
   *
   * @example
   * const adminIds = await store.listUserIdsWithRole?.('admin')
   */
  listUserIdsWithRole?(role: string): Promise<readonly string[]>
  /**
   * Raise the user's credentials epoch by one, atomically, and resolve the new value
   * (`undefined` for an unknown user, or a database without the 0.5.7 column: then sessions and
   * tokens are checked against 0 as before, and revocation still deletes them).
   *
   * Optional in 0.5.x so a custom store written for an earlier 0.5 still compiles; without it
   * revocation works as in 0.5.6 (rows are deleted, no epoch check).
   *
   * @example
   * const epoch = await store.bumpCredentialsEpoch?.(user.id) // 1
   */
  bumpCredentialsEpoch?(userId: string): Promise<number | undefined>

  // Sessions
  createSession(session: SessionRecord): Promise<void>
  findSession(digest: string): Promise<SessionRecord | undefined>
  updateSession(digest: string, patch: SessionPatch): Promise<void>
  deleteSession(digest: string): Promise<void>
  /** Delete every session of a user except `exceptDigest`; resolves how many were deleted. */
  deleteUserSessions(userId: string, exceptDigest?: string): Promise<number>
  listUserSessions(userId: string): Promise<readonly SessionRecord[]>

  // One-time secrets
  putOneTime(record: OneTimeRecord): Promise<void>
  findOneTime(digest: string, purpose: OneTimePurpose): Promise<OneTimeRecord | undefined>
  /** Atomically delete and return the record (single use). */
  consumeOneTime(digest: string, purpose: OneTimePurpose): Promise<OneTimeRecord | undefined>
  deleteUserOneTime(userId: string, purpose: OneTimePurpose): Promise<void>

  // Recovery codes
  replaceRecoveryCodes(userId: string, digests: readonly string[]): Promise<void>
  /** Atomically delete one matching code. True if it existed. */
  consumeRecoveryCode(userId: string, digest: string): Promise<boolean>
  countRecoveryCodes(userId: string): Promise<number>

  // Passkeys
  addPasskey(passkey: PasskeyRecord): Promise<void>
  findPasskeyByCredentialId(credentialId: string): Promise<PasskeyRecord | undefined>
  listPasskeys(userId: string): Promise<readonly PasskeyRecord[]>
  updatePasskey(
    id: string,
    patch: Partial<Pick<PasskeyRecord, 'name' | 'counter' | 'lastUsedAt' | 'backedUp'>>,
  ): Promise<void>
  /**
   * Store a sign-in's new counter only if the stored one is still `expected` (compare-and-set).
   * False when another sign-in moved it first: a cloned authenticator racing the original.
   */
  advancePasskeyCounter(
    id: string,
    expected: number,
    patch: { readonly counter: number; readonly lastUsedAt: number; readonly backedUp: boolean },
  ): Promise<boolean>
  /**
   * Delete one of `userId`'s passkeys, unguarded and without the per-user lock; false when it
   * does not belong to them. Every removal a user or an operator asks for goes through
   * {@link deletePasskeyKeepingSignIn}. The two deliberate exceptions are the engine's own sweeps,
   * where "another way in remains" is not the question:
   * - `removeCredentials` (password reset, first mailbox proof): the owner just proved the mailbox
   *   and sets a password (or signs in by email link) in the same flow;
   * - `system.forgetUser`: the account no longer exists.
   */
  deletePasskey(userId: string, id: string): Promise<boolean>
  /**
   * Delete one of `userId`'s passkeys only if the user still has another way to sign in after it:
   * one of the `counted` credentials other than this passkey (a password, another passkey).
   * Atomic (auth#35): the check and the delete run under one per-user lock, so two removals at
   * once (or a removal and any other operation that takes a way in away) cannot both pass it.
   * Call it outside an app transaction: only there can a deadlock be retried (see the rules above).
   *
   * Resolves `'not-found'` when the passkey is not `userId`'s (or the user does not exist), and
   * `'last-sign-in-method'` when it is their last counted way in; neither changes anything. With
   * `allowLast` the last one is removed too, under the same lock, as `'ok-last'`.
   *
   * Optional in 0.5.x so a custom store written for 0.5.4 still compiles: without it the engine
   * fails closed and refuses every passkey removal a user asks for (`last_sign_in_method`, with a
   * warning saying to implement this method). Implement it: a later minor version may make it required.
   *
   * @example
   * ```ts
   * const outcome = await store.deletePasskeyKeepingSignIn?.(user.id, passkeyId, ['password', 'passkey'])
   * if (outcome === 'last-sign-in-method') throw new AuthError('last_sign_in_method')
   * ```
   */
  deletePasskeyKeepingSignIn?(
    userId: string,
    id: string,
    counted: readonly SignInCredential[],
    options?: PasskeyRemovalOptions,
  ): Promise<PasskeyRemoval>

  // Personal access tokens
  addToken(token: TokenRecord): Promise<void>
  findTokenByDigest(digest: string): Promise<TokenRecord | undefined>
  listTokens(userId: string): Promise<readonly TokenRecord[]>
  touchToken(id: string, at: number): Promise<void>
  /** Delete one of `userId`'s tokens; false when it does not belong to them. */
  deleteToken(userId: string, id: string): Promise<boolean>
  deleteUserTokens(userId: string): Promise<number>
  /**
   * Delete `userId`'s tokens bound to `teamId` (their membership ended). Resolves to the number
   * deleted; 0 on a schema without the 0.5.3 token columns (no token can be bound there).
   */
  deleteTeamTokens(userId: string, teamId: string): Promise<number>
  /**
   * Every token's id and owner, so `node strut auth:kit` can revoke them all one by one (with a
   * `token.revoked` event each) when `apiTokens` goes off (RFC-0030 §2.2). Optional: without it
   * that downgrade is refused.
   */
  listAllTokens?(): Promise<readonly TokenOwner[]>

  // Kit switches (RFC-0030 §2.2)
  /**
   * Counts of what turning features off would affect, for `node strut auth:kit`: never an email,
   * a secret or an id, only numbers. Optional: a store without it makes every downgrade that
   * needs these counts refuse (fail closed).
   */
  credentialImpact?(input: CredentialImpactInput): Promise<CredentialImpact>

  // Teams
  /**
   * Create a team and its first member in one transaction. Resolves `false` (and writes nothing)
   * when the slug is already taken (unique index). The owner's row gets a new membership id
   * exactly as in `putMember`.
   */
  createTeam(team: TeamRecord, owner: MemberRecord): Promise<boolean>
  findTeam(id: string): Promise<TeamRecord | undefined>
  /** The team with this slug (compared byte for byte; slugs are stored lowercase). */
  findTeamBySlug(slug: string): Promise<TeamRecord | undefined>
  findMember(teamId: string, userId: string): Promise<MemberRecord | undefined>
  listMembers(teamId: string): Promise<readonly MemberRecord[]>
  listUserTeams(userId: string): Promise<readonly MemberRecord[]>
  /**
   * Insert or update a membership. A NEW row gets a new random membership id made by the store
   * (`membership-id.ts`; `member.membershipId` is ignored); an existing row keeps its id (a role
   * change) and gets one if it had none. A write must never touch another (team, user) row, even
   * if a made id were to repeat one: the unique index refuses it instead. Before the auth#32
   * migration (no column) memberships are written without an id.
   */
  putMember(member: MemberRecord): Promise<void>
  /**
   * Give the membership of `userId` in `teamId` a membership id if its row has none (rows made
   * before the auth#32 migration), atomically: concurrent calls all answer the one id that was
   * stored. Resolves the row's id, or `undefined` when there is no such membership. Rejects with
   * the database's error when the column is missing (not migrated).
   *
   * Optional in 0.x so a custom store written for an earlier version still compiles: without it a
   * membership with no id cannot have a token bound to it (refused, fail closed).
   */
  ensureMembershipId?(teamId: string, userId: string): Promise<string | undefined>
  removeMember(teamId: string, userId: string): Promise<void>
  /**
   * Change a member's role (`null` removes them), atomically refusing when it would leave the team
   * with no admin. Call it outside an app transaction: only there can a deadlock be retried (see
   * the rules above).
   */
  changeMemberRole(
    teamId: string,
    userId: string,
    role: string | null,
  ): Promise<'ok' | 'not-found' | 'last-admin'>
  /**
   * End a membership: delete the member row AND that user's tokens bound to the team, in ONE
   * transaction, under the same last-owner guard as `changeMemberRole(teamId, userId, null)`.
   * `'not-found'` and `'last-admin'` change nothing; a failure part-way changes nothing either
   * (retry it). On a schema without the 0.5.3 token columns only the member row goes (no token can
   * be bound there). Call it outside an app transaction, like `changeMemberRole`.
   */
  removeMemberWithTokens(teamId: string, userId: string): Promise<'ok' | 'not-found' | 'last-admin'>
  /**
   * Rename a team role on every membership and pending invitation, in one transaction. Idempotent
   * (a second call changes nothing); resolves to the number of rows changed. Used to move teams
   * created before the team role was `owner` (they held `admin`).
   */
  renameTeamRole(from: string, to: string): Promise<number>
  addInvitation(invitation: InvitationRecord): Promise<void>
  findInvitationByDigest(digest: string): Promise<InvitationRecord | undefined>
  listInvitations(teamId: string): Promise<readonly InvitationRecord[]>
  /** Atomically delete and return the invitation (single use). */
  consumeInvitation(id: string): Promise<InvitationRecord | undefined>
}
