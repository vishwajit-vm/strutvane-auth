/**
 * A MySQL and MariaDB {@link AuthStore} and {@link CounterStore} on the framework's ORM
 * `Connection` (`@strutvane/framework/database`), the connection the app, `node strut migrate`
 * and the seeders use.
 *
 * Why on the framework's `Connection` and not a driver of its own: the framework already opens
 * MySQL-family pools with the settings that matter (UTC, a strict `sql_mode`, utf8mb4, JSON as
 * text, big integers that never round, MariaDB detected from the server), reads `.env` and
 * `config/database.ts` the way the app does, and closes the pool on shutdown. Auth reusing it means
 * one pool for the app and one place where the connection settings come from.
 *
 * The tables are the app's migrations (decision #2): the app's own `users` table plus auth's
 * migrations (`node strut auth:migration`, then `node strut migrate`). Nothing here creates or
 * alters a table.
 *
 * MySQL has no `RETURNING` (MariaDB has it for INSERT and DELETE only), and it refuses an
 * `UPDATE` whose condition reads the same table (error 1093). So the atomic operations of the
 * store contract are written the one way every MySQL and MariaDB version runs:
 * - single-use secrets: a transaction that locks the row (`SELECT … FOR UPDATE`) and deletes it;
 *   a second caller waits for the lock, then finds no row;
 * - the TOTP step and the passkey counter: a conditional `UPDATE` (one statement);
 * - "another owner remains": a transaction that locks every member row of the team first, so two
 *   owners demoting each other at once are serialised (CONSISTENCY #117);
 * - "another way to sign in remains" (auth#35): a transaction that locks the user's `users` row
 *   and their passkey rows (locking reads, which always see the latest commit), so two removals
 *   of one user's passkeys are serialised;
 * - counters: `INSERT … ON DUPLICATE KEY UPDATE`, then a read of the row it just locked;
 * - the credentials epoch: an `UPDATE` (+1), then a read of the row it just locked;
 * - a membership upsert (`putMember`): a transaction that locks the (team, user) row, then
 *   updates it or inserts a new one. Not `INSERT … ON DUPLICATE KEY UPDATE`: that updates the row
 *   of ANY unique key the insert repeats, and `team_members.membership_id` is unique too (auth#32),
 *   so a repeated id must fail, never change another member's row;
 * - a missing membership id (`ensureMembershipId`): a transaction with a conditional `UPDATE`
 *   (fills only a NULL), then a read.
 *
 * **Every transaction here runs in {@link transactionWithRetry}** (the guards since auth#38, the
 * rest since auth#40): when InnoDB picks it as a deadlock victim (`ER_LOCK_DEADLOCK`, 1213: the
 * whole transaction is rolled back), the whole transaction runs again (at most four attempts), so
 * the request answers instead of failing with a 500. That is safe because each one, checked one
 * by one:
 * - writes nothing outside the database and calls nothing before it commits (no event, no log, no
 *   mail): the only effect of an attempt is its own rows, and a deadlock rolls all of them back;
 * - decides only from rows it reads (and locks) inside the attempt, or from its arguments: a retry
 *   starts from what the other writer committed, never from a value the failed attempt read.
 * A lock wait timeout (1205) is not retried (see `retry.ts`). Inside an app transaction they run
 * once and never retry: call them outside one.
 *
 * **Exact comparisons.** A MySQL or MariaDB text column usually has a case- and accent-insensitive
 * collation (`utf8mb4_0900_ai_ci`), where `'ACME' = 'acme'` and `'é' = 'e'`. Secrets, emails,
 * slugs and ids must match byte for byte (review F-08), so every text equality in a `WHERE` also
 * compares the binary values ({@link exact}); the plain comparison next to it keeps the index in
 * use. Counter keys are stored as a SHA-256 digest, so no collation can merge two keys.
 *
 * Every value is bound, never interpolated; identifiers are fixed names quoted by `sql.id`.
 *
 * @module
 */
import { createHash } from 'node:crypto'
import { type Connection, type SqlFragment, sql } from '@strutvane/framework/database'
import { TEAM_OWNER_ROLE } from '../config.ts'
import type { Clock } from '../ports/clock.ts'
import { systemClock } from '../ports/clock.ts'
import type { CounterStore } from '../ports/counter-store.ts'
import type { AuthLogger } from '../ports/events.ts'
import type {
  AuthStore,
  InvitationRecord,
  MemberRecord,
  OneTimeRecord,
  PasskeyRecord,
  PasskeyRemoval,
  SessionRecord,
  SignInCredential,
  TeamRecord,
  TokenRecord,
  UserRecord,
} from '../ports/store.ts'
import {
  EPOCH_COLUMN,
  epochMissingWarning,
  epochOf,
  isMissingColumn,
  isMissingTokenTeamColumn,
  seqOf,
  teamIdOf,
} from './columns.ts'
import { credentialKey } from './credential-key.ts'
import { credentialImpactFrom, wayIn } from './impact.ts'
import {
  MEMBERSHIP_ID_COLUMN,
  membershipIdMissingWarning,
  membershipIdOf,
  newMembershipId,
  TOKEN_MEMBERSHIP_COLUMN,
  withMembershipColumn,
} from './membership-id.ts'
import { transactionWithRetry } from './retry.ts'
import {
  methodToStore,
  type SessionMethodReader,
  sessionMethodFields,
  sessionMethodReader,
} from './session-method.ts'
import { byUserId } from './user-order.ts'
import { fromTimestamp, userIdFrom, userKey } from './users-table.ts'

/**
 * The part of the framework's `Connection` the store uses (the app's, or one auth opened).
 * `inTransaction` tells the guards whether they own their transaction (only then is a deadlock
 * retried, auth#38).
 */
export type MysqlConnectionLike = Pick<
  Connection,
  'run' | 'transaction' | 'grammar' | 'inTransaction'
>

type Row = Readonly<Record<string, unknown>>

function str(row: Row, key: string): string {
  const v = row[key]
  if (typeof v !== 'string') throw new TypeError(`mysql store: column ${key} is not text`)
  return v
}
function strOrNull(row: Row, key: string): string | null {
  const v = row[key]
  return v === null || v === undefined ? null : str(row, key)
}
/**
 * A BIGINT, INT or TINYINT column as a number. mysql2 (as the framework configures it) returns
 * numbers, and a string only beyond 2^53, which no epoch-millisecond time reaches: refuse it.
 */
function num(row: Row, key: string): number {
  const v = row[key]
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (typeof v === 'bigint') return Number(v)
  throw new TypeError(`mysql store: column ${key} is not a number`)
}
function numOrNull(row: Row, key: string): number | null {
  const v = row[key]
  return v === null || v === undefined ? null : num(row, key)
}
/** A JSON column (the framework asks mysql2 for JSON as text, so every server answers alike). */
function json(row: Row, key: string): unknown {
  return JSON.parse(str(row, key))
}
function strings(row: Row, key: string): readonly string[] {
  const parsed = json(row, key)
  return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []
}
function record(row: Row, key: string): Readonly<Record<string, string>> {
  const parsed = json(row, key)
  const out: Record<string, string> = {}
  if (typeof parsed === 'object' && parsed !== null)
    for (const [k, v] of Object.entries(parsed)) if (typeof v === 'string') out[k] = v
  return out
}
const bool = (row: Row, key: string): boolean => num(row, key) === 1

/** Exactly one of `allowed`, or a TypeError: an unknown value is never mapped to a default. */
function oneOf<T extends string>(row: Row, key: string, allowed: readonly T[]): T {
  const v = str(row, key)
  const found = allowed.find((a) => a === v)
  if (found === undefined) throw new TypeError(`mysql store: column ${key} has an unknown value`)
  return found
}

const SESSION_STATES: readonly SessionRecord['state'][] = ['active', 'two-factor']

const toUser = (r: Row): UserRecord => ({
  id: userIdFrom(r['id'], 'id'),
  email: str(r, 'email'),
  name: str(r, 'name'),
  passwordHash: strOrNull(r, 'password'),
  emailVerifiedAt: fromTimestamp(r['email_verified_at'], 'email_verified_at'),
  twoFactorSecret: strOrNull(r, 'two_factor_secret'),
  twoFactorConfirmedAt: fromTimestamp(r['two_factor_confirmed_at'], 'two_factor_confirmed_at'),
  twoFactorLastStep: numOrNull(r, 'two_factor_last_step'),
  currentTeamId: strOrNull(r, 'current_team_id'),
  // Rows the app inserted without timestamps have none; the engine only displays it.
  createdAt: fromTimestamp(r['created_at'], 'created_at') ?? 0,
  credentialsEpoch: epochOf(r[EPOCH_COLUMN]),
})

const toSession = (r: Row, methodOf: SessionMethodReader): SessionRecord => ({
  digest: str(r, 'id'),
  userId: str(r, 'user_id'),
  // Fail closed: mapping "anything else" to 'active' would sign in a pending 2FA session.
  state: oneOf(r, 'state', SESSION_STATES),
  // Display only: an unknown value reads as 'unknown' with one warning (auth#36).
  ...sessionMethodFields(methodOf, r['method']),
  createdAt: num(r, 'created_at'),
  lastSeenAt: num(r, 'last_activity'),
  expiresAt: num(r, 'expires_at'),
  idleMs: num(r, 'idle_ms'),
  remember: bool(r, 'remember'),
  passwordConfirmedAt: numOrNull(r, 'password_confirmed_at'),
  impersonatorId: strOrNull(r, 'impersonator_id'),
  ip: strOrNull(r, 'ip_address'),
  userAgent: strOrNull(r, 'user_agent'),
  credentialsEpoch: epochOf(r[EPOCH_COLUMN]),
})

const toOneTime = (r: Row): OneTimeRecord => ({
  digest: str(r, 'digest'),
  purpose: str(r, 'purpose') as OneTimeRecord['purpose'],
  userId: strOrNull(r, 'user_id'),
  payload: record(r, 'payload'),
  createdAt: num(r, 'created_at'),
  expiresAt: num(r, 'expires_at'),
})

const toPasskey = (r: Row): PasskeyRecord => ({
  id: str(r, 'id'),
  userId: str(r, 'user_id'),
  name: str(r, 'name'),
  credentialId: str(r, 'credential_id'),
  publicKey: str(r, 'public_key'),
  counter: num(r, 'counter'),
  transports: strings(r, 'transports'),
  backedUp: bool(r, 'backed_up'),
  createdAt: num(r, 'created_at'),
  lastUsedAt: numOrNull(r, 'last_used_at'),
})

const toToken = (r: Row): TokenRecord => ({
  id: str(r, 'id'),
  userId: str(r, 'user_id'),
  name: str(r, 'name'),
  digest: str(r, 'token'),
  abilities: strings(r, 'abilities'),
  createdAt: num(r, 'created_at'),
  lastUsedAt: numOrNull(r, 'last_used_at'),
  expiresAt: numOrNull(r, 'expires_at'),
  teamId: teamIdOf(r['team_id']),
  teamMembershipId: membershipIdOf(r[TOKEN_MEMBERSHIP_COLUMN]),
  teamMemberSeq: seqOf(r['team_member_seq']),
  credentialsEpoch: epochOf(r[EPOCH_COLUMN]),
})

const toTeam = (r: Row): TeamRecord => ({
  id: str(r, 'id'),
  name: str(r, 'name'),
  slug: strOrNull(r, 'slug'),
  personal: bool(r, 'personal'),
  createdAt: num(r, 'created_at'),
})

const toMember = (r: Row): MemberRecord => ({
  teamId: str(r, 'team_id'),
  userId: str(r, 'user_id'),
  role: str(r, 'role'),
  membershipId: membershipIdOf(r[MEMBERSHIP_ID_COLUMN]),
  seq: seqOf(r['seq']) ?? undefined,
})

const toInvitation = (r: Row): InvitationRecord => ({
  id: str(r, 'id'),
  teamId: str(r, 'team_id'),
  email: str(r, 'email'),
  role: str(r, 'role'),
  digest: str(r, 'code'),
  invitedBy: str(r, 'invited_by'),
  createdAt: num(r, 'created_at'),
  expiresAt: num(r, 'expires_at'),
})

/**
 * Epoch milliseconds → the DATETIME text the framework's ORM writes on MySQL and MariaDB
 * (`YYYY-MM-DD HH:MM:SS.sss`, UTC; the connection runs in UTC). An ISO string with `T` and `Z` is
 * refused by a strict `sql_mode`.
 *
 * @example
 * mysqlTimestamp(0) // '1970-01-01 00:00:00.000'
 */
export function mysqlTimestamp(ms: number | null): string | null {
  if (ms === null) return null
  const iso = new Date(ms).toISOString()
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}`
}

/** `column = value`, byte for byte whatever the column's collation (see the module docs). */
const exact = (column: string, value: string): SqlFragment =>
  sql`(${sql.id(column)} = ${value} AND CAST(${sql.id(column)} AS BINARY) = CAST(${value} AS BINARY))`

/** Several conditions joined with AND. */
const all = (...conditions: readonly SqlFragment[]): SqlFragment => sql.join(conditions, ' AND ')

/** Column names `updateUser` / `updateSession` / `updatePasskey` may write, by patch key. */
const USER_COLUMNS: Readonly<Record<string, string>> = {
  name: 'name',
  passwordHash: 'password',
  emailVerifiedAt: 'email_verified_at',
  twoFactorSecret: 'two_factor_secret',
  twoFactorConfirmedAt: 'two_factor_confirmed_at',
  twoFactorLastStep: 'two_factor_last_step',
  currentTeamId: 'current_team_id',
}
/** Patch keys whose users-table column is a DATETIME. */
const USER_TIMESTAMPS: ReadonlySet<string> = new Set(['emailVerifiedAt', 'twoFactorConfirmedAt'])
const SESSION_COLUMNS: Readonly<Record<string, string>> = {
  lastSeenAt: 'last_activity',
  passwordConfirmedAt: 'password_confirmed_at',
  credentialsEpoch: 'credentials_epoch',
}
const PASSKEY_COLUMNS: Readonly<Record<string, string>> = {
  name: 'name',
  counter: 'counter',
  lastUsedAt: 'last_used_at',
  backedUp: 'backed_up',
}

/**
 * `a = ?, b = ?` from a patch through a fixed column map (keys never come from input), or
 * `undefined` when nothing in the patch is writable.
 */
function setClause(
  patch: object,
  columns: Readonly<Record<string, string>>,
  timestamps: ReadonlySet<string> = new Set(),
): SqlFragment | undefined {
  const parts: SqlFragment[] = []
  for (const [key, value] of Object.entries(patch)) {
    const column = columns[key]
    if (column === undefined || value === undefined) continue
    const bound =
      typeof value === 'boolean'
        ? value
          ? 1
          : 0
        : timestamps.has(key) && (typeof value === 'number' || value === null)
          ? mysqlTimestamp(value)
          : value
    parts.push(sql`${sql.id(column)} = ${bound}`)
  }
  return parts.length === 0 ? undefined : sql.join(parts, ', ')
}

/** Was this a unique-key violation (anywhere in the cause chain)? */
function isDuplicate(db: MysqlConnectionLike, error: unknown): boolean {
  for (let e: unknown = error, depth = 0; e !== undefined && e !== null && depth < 5; depth++) {
    if (db.grammar.isUniqueViolation(e)) return true
    e = (e as { cause?: unknown }).cause
  }
  return false
}

/**
 * Did a unique violation name the `team_members.membership_id` index (auth#32)? mysql2 puts the
 * key name in the message (`Duplicate entry '…' for key 'team_members.team_members_membership_id_unique'`).
 */
function namesMembershipIndex(error: unknown): boolean {
  for (let e: unknown = error, depth = 0; e instanceof Error && depth < 5; depth++) {
    if (/for key '[^']*membership_id[^']*'/.test(e.message)) return true
    e = (e as { cause?: unknown }).cause
  }
  return false
}

/** Options for {@link mysqlAuthStore}. */
export interface MysqlAuthStoreOptions {
  /**
   * Where the store reports rows it reads in a safe way instead of throwing (a session `method`
   * this version does not know, auth#36). The app provider passes the framework's logger.
   */
  readonly logger?: AuthLogger
}

/**
 * An {@link AuthStore} on a MySQL or MariaDB `Connection` of the framework. The tables must
 * exist: the app's migrations create them (`node strut migrate`).
 *
 * @example
 * ```ts
 * const store = mysqlAuthStore(app.make(DatabaseConnectionToken), { logger })
 * ```
 */
export function mysqlAuthStore(
  db: MysqlConnectionLike,
  options: MysqlAuthStoreOptions = {},
): AuthStore {
  const methodOf = sessionMethodReader('mysql', options.logger)
  const warnEpochMissing = epochMissingWarning(options.logger)
  const warnMembershipMissing = membershipIdMissingWarning(options.logger)
  const toSessionRow = (r: Row): SessionRecord => toSession(r, methodOf)
  const rows = async (fragment: SqlFragment): Promise<readonly Row[]> =>
    (await db.run(fragment)).rows
  const first = async (fragment: SqlFragment): Promise<Row | undefined> => (await rows(fragment))[0]
  const run = async (fragment: SqlFragment): Promise<number> =>
    (await db.run(fragment)).rowsAffected
  const id = sql.id

  /** The INSERT of a NEW membership row, with a new membership id unless the column is missing. */
  const insertMember = (m: MemberRecord, withId: boolean): SqlFragment =>
    withId
      ? sql`INSERT INTO ${id('team_members')} (${id('team_id')}, ${id('user_id')}, ${id('role')}, ${id(MEMBERSHIP_ID_COLUMN)})
          VALUES (${m.teamId}, ${m.userId}, ${m.role}, ${newMembershipId()})`
      : sql`INSERT INTO ${id('team_members')} (${id('team_id')}, ${id('user_id')}, ${id('role')})
          VALUES (${m.teamId}, ${m.userId}, ${m.role})`

  /**
   * Lock the row matching `where` in `table`, delete it and hand it back (single use). A deadlock
   * victim is retried as a whole (auth#40): the retry locks and reads the row again, so a row
   * another caller took in the meantime is not found, and a secret is still handed out at most once.
   */
  const take = (table: string, where: SqlFragment): Promise<Row | undefined> =>
    transactionWithRetry(db, async () => {
      const row = await first(sql`SELECT * FROM ${id(table)} WHERE ${where} FOR UPDATE`)
      if (row === undefined) return undefined
      return (await run(sql`DELETE FROM ${id(table)} WHERE ${where}`)) === 1 ? row : undefined
    })

  const findUser = async (key: string): Promise<UserRecord | undefined> => {
    const row = await first(sql`SELECT * FROM ${id('users')} WHERE ${id('id')} = ${key}`)
    return row ? toUser(row) : undefined
  }

  /**
   * The last-owner guarded role change (`role` null removes the member). With `withTokens`, the
   * removed member's tokens bound to this team are deleted in the SAME transaction: a failure
   * rolls both back. MySQL/MariaDB undo only the failing statement on an unknown column, so a
   * schema without the 0.5.3 columns just skips the token delete.
   *
   * A deadlock victim is retried as a whole (auth#38): every attempt locks and reads the member
   * rows again, so a retry decides from what the other transaction committed.
   */
  const changeRole = (
    teamId: string,
    userId: string,
    role: string | null,
    withTokens: boolean,
  ): Promise<'ok' | 'not-found' | 'last-admin'> =>
    // Lock every member row of the team first: a concurrent change on the same team waits here,
    // then sees this one's result, so two owners can't demote each other at once (#117).
    transactionWithRetry(db, async () => {
      const members = (
        await rows(
          sql`SELECT ${id('user_id')}, ${id('role')} FROM ${id('team_members')} WHERE ${exact('team_id', teamId)} FOR UPDATE`,
        )
      ).map((r) => ({ userId: str(r, 'user_id'), role: str(r, 'role') }))
      const member = members.find((m) => m.userId === userId)
      if (member === undefined) return 'not-found'
      const otherOwner = members.some((m) => m.userId !== userId && m.role === TEAM_OWNER_ROLE)
      if (member.role === TEAM_OWNER_ROLE && role !== TEAM_OWNER_ROLE && !otherOwner)
        return 'last-admin'
      const where = all(exact('team_id', teamId), exact('user_id', userId))
      await run(
        role === null
          ? sql`DELETE FROM ${id('team_members')} WHERE ${where}`
          : sql`UPDATE ${id('team_members')} SET ${id('role')} = ${role} WHERE ${where}`,
      )
      if (withTokens)
        try {
          await run(
            sql`DELETE FROM ${id('personal_access_tokens')} WHERE ${all(exact('user_id', userId), exact('team_id', teamId))}`,
          )
        } catch (error) {
          if (!isMissingTokenTeamColumn(error)) throw error
        }
      return 'ok'
    })
  return {
    async createUser(u) {
      // The id is the users table's own (auto-increment): `u.id` is the engine's proposal, used
      // only by the in-memory store. The email's unique index makes a taken address a no-op.
      const createdAt = mysqlTimestamp(u.createdAt)
      let inserted: { readonly insertId?: number | string }
      try {
        inserted = await db.run(
          sql`INSERT INTO ${id('users')} (${id('email')}, ${id('name')}, ${id('password')}, ${id('email_verified_at')},
               ${id('two_factor_secret')}, ${id('two_factor_confirmed_at')}, ${id('two_factor_last_step')},
               ${id('current_team_id')}, ${id('created_at')}, ${id('updated_at')})
              VALUES (${u.email}, ${u.name}, ${u.passwordHash}, ${mysqlTimestamp(u.emailVerifiedAt)},
               ${u.twoFactorSecret}, ${mysqlTimestamp(u.twoFactorConfirmedAt)}, ${u.twoFactorLastStep},
               ${u.currentTeamId}, ${createdAt}, ${createdAt})`,
        )
      } catch (error) {
        if (isDuplicate(db, error)) return undefined
        throw error
      }
      const key = inserted.insertId === undefined ? undefined : userKey(String(inserted.insertId))
      if (key !== undefined) return findUser(key)
      const row = await first(sql`SELECT * FROM ${id('users')} WHERE ${exact('email', u.email)}`)
      return row ? toUser(row) : undefined
    },
    async findUserById(userId) {
      const key = userKey(userId)
      return key === undefined ? undefined : findUser(key)
    },
    async findUserByEmail(email) {
      const row = await first(sql`SELECT * FROM ${id('users')} WHERE ${exact('email', email)}`)
      return row ? toUser(row) : undefined
    },
    async updateUser(userId, patch) {
      const key = userKey(userId)
      const set = setClause(patch, USER_COLUMNS, USER_TIMESTAMPS)
      if (key === undefined || set === undefined) return
      await run(
        sql`UPDATE ${id('users')} SET ${set}, ${id('updated_at')} = ${mysqlTimestamp(Date.now())} WHERE ${id('id')} = ${key}`,
      )
    },
    async advanceTotpStep(userId, step) {
      const key = userKey(userId)
      if (key === undefined) return false
      return (
        (await run(
          sql`UPDATE ${id('users')} SET ${id('two_factor_last_step')} = ${step}
              WHERE ${id('id')} = ${key} AND (${id('two_factor_last_step')} IS NULL OR ${id('two_factor_last_step')} < ${step})`,
        )) === 1
      )
    },
    async listUserRoles(userId) {
      const key = userKey(userId)
      if (key === undefined) return []
      const found = await rows(
        sql`SELECT ${id('role')} FROM ${id('user_roles')} WHERE ${id('user_id')} = ${key}`,
      )
      // Sorted here, not by ORDER BY: the column's collation would order 'B' and 'a' its own way.
      return found.map((r) => str(r, 'role')).sort()
    },
    async setUserRoles(userId, roles) {
      const key = userKey(userId)
      if (key === undefined) throw new TypeError('mysql store: not a users table id')
      // Delete, then insert the given set: a deadlock victim is retried as a whole (auth#40), and
      // every attempt starts with the delete, so the result is exactly `roles`, never a mix.
      await transactionWithRetry(db, async () => {
        await run(sql`DELETE FROM ${id('user_roles')} WHERE ${id('user_id')} = ${key}`)
        for (const role of new Set(roles))
          await run(
            sql`INSERT INTO ${id('user_roles')} (${id('user_id')}, ${id('role')}) VALUES (${key}, ${role})`,
          )
      })
    },
    async listUserIdsWithRole(role) {
      // Only rows whose account still exists: a role row whose user is gone is never listed as an
      // admin. The role compares byte for byte (exact), like every other lookup here; sorted in
      // code, not by the column's collation.
      const found = await rows(
        sql`SELECT ${id('user_id')} FROM ${id('user_roles')} WHERE ${exact('role', role)} AND ${id('user_id')} IN (SELECT ${id('id')} FROM ${id('users')})`,
      )
      return found.map((r) => userIdFrom(r['user_id'], 'user_roles.user_id')).sort(byUserId)
    },
    async bumpCredentialsEpoch(userId) {
      const key = userKey(userId)
      if (key === undefined) return undefined
      try {
        // No RETURNING in MySQL: the UPDATE locks the row until the transaction ends, so the read
        // after it sees this bump and no other. On its own it holds that one row lock, so it never
        // closes a lock cycle; it still runs in the retry helper like every transaction here
        // (auth#40): if a deadlock ever rolls it back, the +1 is gone and the retry adds it once.
        return await transactionWithRetry(db, async () => {
          const changed = await run(
            sql`UPDATE ${id('users')} SET ${id(EPOCH_COLUMN)} = COALESCE(${id(EPOCH_COLUMN)}, 0) + 1 WHERE ${id('id')} = ${key}`,
          )
          if (changed !== 1) return undefined
          const row = await first(
            sql`SELECT ${id(EPOCH_COLUMN)} FROM ${id('users')} WHERE ${id('id')} = ${key}`,
          )
          return row ? epochOf(row[EPOCH_COLUMN]) : undefined
        })
      } catch (error) {
        if (!isMissingColumn(error, [EPOCH_COLUMN])) throw error
        warnEpochMissing()
        return undefined
      }
    },

    async createSession(s) {
      // The epoch column only when it is not 0: before the 0.5.7 migration every epoch is 0.
      const epoch = s.credentialsEpoch ?? 0
      await run(
        sql`INSERT INTO ${id('auth_sessions')} (${id('id')}, ${id('user_id')}, ${id('state')}, ${id('method')},
             ${id('created_at')}, ${id('last_activity')}, ${id('expires_at')}, ${id('idle_ms')}, ${id('remember')},
             ${id('password_confirmed_at')}, ${id('impersonator_id')}, ${id('ip_address')}, ${id('user_agent')}${epoch > 0 ? sql`, ${id(EPOCH_COLUMN)}` : sql``})
            VALUES (${s.digest}, ${s.userId}, ${s.state}, ${methodToStore(s)}, ${s.createdAt}, ${s.lastSeenAt},
             ${s.expiresAt}, ${s.idleMs}, ${s.remember ? 1 : 0}, ${s.passwordConfirmedAt},
             ${s.impersonatorId}, ${s.ip}, ${s.userAgent}${epoch > 0 ? sql`, ${epoch}` : sql``})`,
      )
    },
    async findSession(digest) {
      const row = await first(
        sql`SELECT * FROM ${id('auth_sessions')} WHERE ${exact('id', digest)}`,
      )
      return row ? toSessionRow(row) : undefined
    },
    async updateSession(digest, patch) {
      const set = setClause(patch, SESSION_COLUMNS)
      if (set !== undefined)
        await run(sql`UPDATE ${id('auth_sessions')} SET ${set} WHERE ${exact('id', digest)}`)
    },
    async deleteSession(digest) {
      await run(sql`DELETE FROM ${id('auth_sessions')} WHERE ${exact('id', digest)}`)
    },
    async deleteUserSessions(userId, exceptDigest) {
      const owner = exact('user_id', userId)
      return run(
        exceptDigest === undefined
          ? sql`DELETE FROM ${id('auth_sessions')} WHERE ${owner}`
          : sql`DELETE FROM ${id('auth_sessions')} WHERE ${owner} AND NOT ${exact('id', exceptDigest)}`,
      )
    },
    async listUserSessions(userId) {
      return (
        await rows(
          sql`SELECT * FROM ${id('auth_sessions')} WHERE ${exact('user_id', userId)} ORDER BY ${id('seq')}`,
        )
      ).map(toSessionRow)
    },

    async putOneTime(r) {
      // REPLACE: a record with the same purpose and digest is overwritten, like SQLite's
      // INSERT OR REPLACE (the unique key is (purpose, digest)).
      await run(
        sql`REPLACE INTO ${id('auth_one_time_tokens')} (${id('digest')}, ${id('purpose')}, ${id('user_id')}, ${id('payload')}, ${id('created_at')}, ${id('expires_at')})
            VALUES (${r.digest}, ${r.purpose}, ${r.userId}, ${JSON.stringify(r.payload)}, ${r.createdAt}, ${r.expiresAt})`,
      )
    },
    async findOneTime(digest, purpose) {
      const row = await first(
        sql`SELECT * FROM ${id('auth_one_time_tokens')} WHERE ${all(exact('digest', digest), exact('purpose', purpose))}`,
      )
      return row ? toOneTime(row) : undefined
    },
    async consumeOneTime(digest, purpose) {
      const row = await take(
        'auth_one_time_tokens',
        all(exact('digest', digest), exact('purpose', purpose)),
      )
      return row ? toOneTime(row) : undefined
    },
    async deleteUserOneTime(userId, purpose) {
      await run(
        sql`DELETE FROM ${id('auth_one_time_tokens')} WHERE ${all(exact('user_id', userId), exact('purpose', purpose))}`,
      )
    },

    async replaceRecoveryCodes(userId, digests) {
      // Delete, then insert the new set: retried as a whole on a deadlock (auth#40), and every
      // attempt starts with the delete, so exactly the new codes are left, never old ones as well.
      await transactionWithRetry(db, async () => {
        await run(
          sql`DELETE FROM ${id('two_factor_recovery_codes')} WHERE ${exact('user_id', userId)}`,
        )
        for (const d of digests)
          await run(
            sql`INSERT INTO ${id('two_factor_recovery_codes')} (${id('user_id')}, ${id('digest')}) VALUES (${userId}, ${d})`,
          )
      })
    },
    async consumeRecoveryCode(userId, digest) {
      return (
        (await run(
          sql`DELETE FROM ${id('two_factor_recovery_codes')} WHERE ${all(exact('user_id', userId), exact('digest', digest))}`,
        )) === 1
      )
    },
    async countRecoveryCodes(userId) {
      const row = await first(
        sql`SELECT COUNT(*) AS ${id('n')} FROM ${id('two_factor_recovery_codes')} WHERE ${exact('user_id', userId)}`,
      )
      return row ? num(row, 'n') : 0
    },

    async addPasskey(p) {
      await run(
        sql`INSERT INTO ${id('passkeys')} (${id('id')}, ${id('user_id')}, ${id('name')}, ${id('credential_id')}, ${id('credential_key')},
             ${id('public_key')}, ${id('counter')}, ${id('transports')}, ${id('backed_up')}, ${id('created_at')}, ${id('last_used_at')})
            VALUES (${p.id}, ${p.userId}, ${p.name}, ${p.credentialId}, ${credentialKey(p.credentialId)}, ${p.publicKey},
             ${p.counter}, ${JSON.stringify(p.transports)}, ${p.backedUp ? 1 : 0}, ${p.createdAt}, ${p.lastUsedAt})`,
      )
    },
    async findPasskeyByCredentialId(credentialId) {
      // credential_id is TEXT (up to 1,023 bytes); credential_key (its digest) is the indexed column.
      const row = await first(
        sql`SELECT * FROM ${id('passkeys')} WHERE ${exact('credential_key', credentialKey(credentialId))}
            AND CAST(${id('credential_id')} AS BINARY) = CAST(${credentialId} AS BINARY)`,
      )
      return row ? toPasskey(row) : undefined
    },
    async listPasskeys(userId) {
      return (
        await rows(
          sql`SELECT * FROM ${id('passkeys')} WHERE ${exact('user_id', userId)} ORDER BY ${id('created_at')}, ${id('seq')}`,
        )
      ).map(toPasskey)
    },
    async updatePasskey(passkeyId, patch) {
      const set = setClause(patch, PASSKEY_COLUMNS)
      if (set !== undefined)
        await run(sql`UPDATE ${id('passkeys')} SET ${set} WHERE ${exact('id', passkeyId)}`)
    },
    async advancePasskeyCounter(passkeyId, expected, patch) {
      return (
        (await run(
          sql`UPDATE ${id('passkeys')} SET ${id('counter')} = ${patch.counter}, ${id('last_used_at')} = ${patch.lastUsedAt},
               ${id('backed_up')} = ${patch.backedUp ? 1 : 0}
              WHERE ${exact('id', passkeyId)} AND ${id('counter')} = ${expected}`,
        )) === 1
      )
    },
    async deletePasskey(userId, passkeyId) {
      return (
        (await run(
          sql`DELETE FROM ${id('passkeys')} WHERE ${all(exact('id', passkeyId), exact('user_id', userId))}`,
        )) === 1
      )
    },
    async deletePasskeyKeepingSignIn(userId, passkeyId, counted, options = {}) {
      const key = userKey(userId)
      if (key === undefined) return 'not-found'
      // A deadlock victim is retried as a whole (auth#38); each attempt locks and reads again.
      return transactionWithRetry(db, async (): Promise<PasskeyRemoval> => {
        // Lock the user's row, then all their passkey rows: a concurrent removal waits here, and
        // these LOCKING reads see its commit (a plain read could use an older snapshot under
        // REPEATABLE READ). Two removals of the last two passkeys cannot both pass (auth#35).
        const user = await first(
          sql`SELECT ${id('password')} FROM ${id('users')} WHERE ${id('id')} = ${key} FOR UPDATE`,
        )
        if (user === undefined) return 'not-found'
        const keys = (
          await rows(
            sql`SELECT ${id('id')} FROM ${id('passkeys')} WHERE ${exact('user_id', userId)} FOR UPDATE`,
          )
        ).map((r) => str(r, 'id'))
        if (!keys.includes(passkeyId)) return 'not-found'
        const otherWayIn: Record<SignInCredential, () => boolean> = {
          password: () => strOrNull(user, 'password') !== null,
          passkey: () => keys.some((k) => k !== passkeyId),
        }
        const last = !counted.some((kind) => otherWayIn[kind]())
        if (last && options.allowLast !== true) return 'last-sign-in-method'
        await run(
          sql`DELETE FROM ${id('passkeys')} WHERE ${all(exact('id', passkeyId), exact('user_id', userId))}`,
        )
        return last ? 'ok-last' : 'ok'
      })
    },

    async addToken(t) {
      // The team columns only for a bound token (an app that has not migrated has no columns),
      // the epoch only when it is not 0 (likewise before the 0.5.7 migration). A bound token
      // records its membership id (auth#32), never the row key.
      const epoch = t.credentialsEpoch ?? 0
      const teamColumns = t.teamId ? sql`, ${id('team_id')}, ${id(TOKEN_MEMBERSHIP_COLUMN)}` : sql``
      const teamValues = t.teamId ? sql`, ${t.teamId}, ${t.teamMembershipId ?? null}` : sql``
      const epochColumn = epoch > 0 ? sql`, ${id(EPOCH_COLUMN)}` : sql``
      const epochValue = epoch > 0 ? sql`, ${epoch}` : sql``
      await run(
        sql`INSERT INTO ${id('personal_access_tokens')} (${id('id')}, ${id('user_id')}, ${id('name')}, ${id('token')},
             ${id('abilities')}, ${id('created_at')}, ${id('last_used_at')}, ${id('expires_at')}${teamColumns}${epochColumn})
            VALUES (${t.id}, ${t.userId}, ${t.name}, ${t.digest}, ${JSON.stringify(t.abilities)}, ${t.createdAt},
             ${t.lastUsedAt}, ${t.expiresAt}${teamValues}${epochValue})`,
      )
    },
    async findTokenByDigest(digest) {
      const row = await first(
        sql`SELECT * FROM ${id('personal_access_tokens')} WHERE ${exact('token', digest)}`,
      )
      return row ? toToken(row) : undefined
    },
    async listTokens(userId) {
      return (
        await rows(
          sql`SELECT * FROM ${id('personal_access_tokens')} WHERE ${exact('user_id', userId)} ORDER BY ${id('created_at')}, ${id('seq')}`,
        )
      ).map(toToken)
    },
    async touchToken(tokenId, at) {
      await run(
        sql`UPDATE ${id('personal_access_tokens')} SET ${id('last_used_at')} = ${at} WHERE ${exact('id', tokenId)}`,
      )
    },
    async deleteToken(userId, tokenId) {
      return (
        (await run(
          sql`DELETE FROM ${id('personal_access_tokens')} WHERE ${all(exact('id', tokenId), exact('user_id', userId))}`,
        )) === 1
      )
    },
    async deleteUserTokens(userId) {
      return run(sql`DELETE FROM ${id('personal_access_tokens')} WHERE ${exact('user_id', userId)}`)
    },
    async listAllTokens() {
      return (
        await rows(
          sql`SELECT ${id('id')}, ${id('user_id')} FROM ${id('personal_access_tokens')} ORDER BY ${id('created_at')}, ${id('seq')}`,
        )
      ).map((r) => ({ id: String(r['id']), userId: String(r['user_id']) }))
    },
    async credentialImpact(input) {
      // MySQL compares the text user_id with the integer id numerically, so no cast is needed.
      const parts = {
        password: sql`u.password IS NOT NULL`,
        passkey: sql`EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id)`,
        always: sql`1 = 1`,
        never: sql`1 = 0`,
      }
      const anyOf = (terms: readonly SqlFragment[]) => sql`(${sql.join(terms, ' OR ')})`
      const before = wayIn(input.before, parts, anyOf)
      const after = wayIn(input.after, parts, anyOf)
      return credentialImpactFrom(
        await first(sql`SELECT
          (SELECT COUNT(*) FROM users u WHERE u.two_factor_confirmed_at IS NOT NULL AND u.two_factor_secret IS NOT NULL) AS two_factor_users,
          (SELECT COUNT(DISTINCT user_id) FROM passkeys) AS passkey_users,
          (SELECT COUNT(*) FROM users u WHERE ${before} AND NOT ${after}) AS stranded_users,
          (SELECT COUNT(*) FROM personal_access_tokens WHERE expires_at IS NULL OR expires_at > ${input.now}) AS live_tokens,
          (SELECT COUNT(*) FROM teams) AS teams,
          (SELECT COUNT(*) FROM team_members) AS team_members`),
      )
    },
    async deleteTeamTokens(userId, teamId) {
      try {
        return await run(
          sql`DELETE FROM ${id('personal_access_tokens')} WHERE ${all(exact('user_id', userId), exact('team_id', teamId))}`,
        )
      } catch (error) {
        if (isMissingTokenTeamColumn(error)) return 0
        throw error
      }
    },

    async createTeam(team, owner) {
      // A taken id or slug makes the whole transaction roll back: nothing is created. A deadlock
      // victim is retried as a whole (auth#40); a retry that then finds the id or slug taken (by
      // the writer that won) answers `false`, like any taken id.
      // Without the auth#32 column the first attempt rolls back as a whole and the second one
      // writes the owner row without a membership id.
      return withMembershipColumn(async (withId) => {
        try {
          await transactionWithRetry(db, async () => {
            await run(
              sql`INSERT INTO ${id('teams')} (${id('id')}, ${id('name')}, ${id('slug')}, ${id('personal')}, ${id('created_at')})
                  VALUES (${team.id}, ${team.name}, ${team.slug}, ${team.personal ? 1 : 0}, ${team.createdAt})`,
            )
            await run(insertMember(owner, withId))
          })
          return true
        } catch (error) {
          // A taken team id or slug answers false; a repeated membership id (which
          // randomUUID never makes) is an error, as on the other stores.
          if (isDuplicate(db, error) && !namesMembershipIndex(error)) return false
          throw error
        }
      }, warnMembershipMissing)
    },
    async findTeam(teamId) {
      const row = await first(sql`SELECT * FROM ${id('teams')} WHERE ${exact('id', teamId)}`)
      return row ? toTeam(row) : undefined
    },
    async findTeamBySlug(slug) {
      const row = await first(sql`SELECT * FROM ${id('teams')} WHERE ${exact('slug', slug)}`)
      return row ? toTeam(row) : undefined
    },
    async findMember(teamId, userId) {
      const row = await first(
        sql`SELECT * FROM ${id('team_members')} WHERE ${all(exact('team_id', teamId), exact('user_id', userId))}`,
      )
      return row ? toMember(row) : undefined
    },
    async listMembers(teamId) {
      const found = await rows(
        sql`SELECT * FROM ${id('team_members')} WHERE ${exact('team_id', teamId)}`,
      )
      return found.map(toMember).sort((a, b) => (a.userId < b.userId ? -1 : 1))
    },
    async listUserTeams(userId) {
      const found = await rows(
        sql`SELECT * FROM ${id('team_members')} WHERE ${exact('user_id', userId)}`,
      )
      return found.map(toMember).sort((a, b) => (a.teamId < b.teamId ? -1 : 1))
    },
    async putMember(m) {
      const where = all(exact('team_id', m.teamId), exact('user_id', m.userId))
      // Lock the (team, user) row, then update it or insert a new one (see the module notes for
      // why not ON DUPLICATE KEY UPDATE). Two first inserts of one member race: the loser is a
      // deadlock victim (retried by the helper) or, under READ COMMITTED, a duplicate key; that
      // one runs once more and then finds the row. A repeated membership id fails the insert the
      // same way, and the second run makes a new id.
      const attempt = (withId: boolean): Promise<void> =>
        transactionWithRetry(db, async () => {
          const found = await first(
            sql`SELECT ${id('seq')} FROM ${id('team_members')} WHERE ${where} FOR UPDATE`,
          )
          if (found === undefined) {
            await run(insertMember(m, withId))
            return
          }
          await run(
            withId
              ? sql`UPDATE ${id('team_members')} SET ${id('role')} = ${m.role},
                  ${id(MEMBERSHIP_ID_COLUMN)} = COALESCE(${id(MEMBERSHIP_ID_COLUMN)}, ${newMembershipId()}) WHERE ${where}`
              : sql`UPDATE ${id('team_members')} SET ${id('role')} = ${m.role} WHERE ${where}`,
          )
        })
      await withMembershipColumn(async (withId) => {
        try {
          await attempt(withId)
        } catch (error) {
          if (!isDuplicate(db, error)) throw error
          await attempt(withId)
        }
      }, warnMembershipMissing)
    },
    async ensureMembershipId(teamId, userId) {
      const where = all(exact('team_id', teamId), exact('user_id', userId))
      // Fills only a NULL (row-locked): a concurrent caller's UPDATE then matches nothing, and
      // both read the id stored first. In the retry helper like every other write here: a
      // deadlock victim runs again from the start (it decides only from the row it reads).
      const row = await transactionWithRetry(db, async () => {
        await run(
          sql`UPDATE ${id('team_members')} SET ${id(MEMBERSHIP_ID_COLUMN)} = ${newMembershipId()}
              WHERE ${where} AND ${id(MEMBERSHIP_ID_COLUMN)} IS NULL`,
        )
        return first(
          sql`SELECT ${id(MEMBERSHIP_ID_COLUMN)} FROM ${id('team_members')} WHERE ${where}`,
        )
      })
      return row ? (membershipIdOf(row[MEMBERSHIP_ID_COLUMN]) ?? undefined) : undefined
    },
    async removeMember(teamId, userId) {
      await run(
        sql`DELETE FROM ${id('team_members')} WHERE ${all(exact('team_id', teamId), exact('user_id', userId))}`,
      )
    },
    async renameTeamRole(from, to) {
      // Retried as a whole on a deadlock (auth#40): the retry renames the rows that have `from`
      // after the other writer's commit, and counts only those.
      return transactionWithRetry(
        db,
        async () =>
          (await run(
            sql`UPDATE ${id('team_members')} SET ${id('role')} = ${to} WHERE ${exact('role', from)}`,
          )) +
          (await run(
            sql`UPDATE ${id('team_invitations')} SET ${id('role')} = ${to} WHERE ${exact('role', from)}`,
          )),
      )
    },
    async changeMemberRole(teamId, userId, role) {
      return changeRole(teamId, userId, role, false)
    },
    async removeMemberWithTokens(teamId, userId) {
      return changeRole(teamId, userId, null, true)
    },
    async addInvitation(i) {
      await run(
        sql`INSERT INTO ${id('team_invitations')} (${id('id')}, ${id('team_id')}, ${id('email')}, ${id('role')}, ${id('code')},
             ${id('invited_by')}, ${id('created_at')}, ${id('expires_at')})
            VALUES (${i.id}, ${i.teamId}, ${i.email}, ${i.role}, ${i.digest}, ${i.invitedBy}, ${i.createdAt}, ${i.expiresAt})`,
      )
    },
    async findInvitationByDigest(digest) {
      const row = await first(
        sql`SELECT * FROM ${id('team_invitations')} WHERE ${exact('code', digest)}`,
      )
      return row ? toInvitation(row) : undefined
    },
    async listInvitations(teamId) {
      return (
        await rows(
          sql`SELECT * FROM ${id('team_invitations')} WHERE ${exact('team_id', teamId)} ORDER BY ${id('created_at')}, ${id('seq')}`,
        )
      ).map(toInvitation)
    },
    async consumeInvitation(invitationId) {
      const row = await take('team_invitations', exact('id', invitationId))
      return row ? toInvitation(row) : undefined
    },
  }
}

/**
 * The stored form of a counter key: its SHA-256 (hex). A case- or accent-insensitive collation
 * could otherwise merge two different keys into one limit (`login:email:josé@…` and
 * `login:email:jose@…`), and long keys would not fit the indexed column.
 */
const counterKey = (key: string): string => createHash('sha256').update(key).digest('hex')

/**
 * A shared {@link CounterStore} on MySQL or MariaDB: every app instance on the database shares the
 * limits. `auth_counters` comes from auth's migration.
 */
export function mysqlCounterStore(
  db: MysqlConnectionLike,
  clock: Clock = systemClock,
): CounterStore {
  const id = sql.id
  const table = id('auth_counters')
  const read = async (key: string, now: number | undefined): Promise<number | undefined> => {
    const row = (
      await db.run(
        now === undefined
          ? sql`SELECT ${id('value')} FROM ${table} WHERE ${id('key')} = ${key}`
          : sql`SELECT ${id('value')} FROM ${table} WHERE ${id('key')} = ${key} AND ${id('expires_at')} > ${now}`,
      )
    ).rows[0]
    return row ? num(row, 'value') : undefined
  }
  return {
    async increment(key, ttlMs) {
      const k = counterKey(key)
      const now = clock.now()
      // MySQL applies the assignments left to right: `value` reads the OLD `expires_at`, and so
      // does `expires_at` itself, so both see whether the window had ended. A deadlock victim is
      // retried as a whole (auth#40): the failed attempt's +1 was rolled back, so each call still
      // counts exactly once.
      return transactionWithRetry(db, async () => {
        await db.run(
          sql`INSERT INTO ${table} (${id('key')}, ${id('value')}, ${id('expires_at')}) VALUES (${k}, 1, ${now + ttlMs})
              ON DUPLICATE KEY UPDATE
                ${id('value')} = IF(${id('expires_at')} <= ${now}, 1, ${id('value')} + 1),
                ${id('expires_at')} = IF(${id('expires_at')} <= ${now}, ${now + ttlMs}, ${id('expires_at')})`,
        )
        // The row is locked by this transaction's write: the read sees exactly its own result.
        return (await read(k, undefined)) ?? 1
      })
    },
    async get(key) {
      return read(counterKey(key), clock.now())
    },
    async set(key, value, ttlMs) {
      const expires = clock.now() + ttlMs
      await db.run(
        sql`INSERT INTO ${table} (${id('key')}, ${id('value')}, ${id('expires_at')}) VALUES (${counterKey(key)}, ${value}, ${expires})
            ON DUPLICATE KEY UPDATE ${id('value')} = ${value}, ${id('expires_at')} = ${expires}`,
      )
    },
    async delete(key) {
      await db.run(sql`DELETE FROM ${table} WHERE ${id('key')} = ${counterKey(key)}`)
    },
  }
}
