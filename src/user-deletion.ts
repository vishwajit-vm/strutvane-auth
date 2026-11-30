/**
 * `deleteUserAuthRows()`: remove auth's rows for a deleted user, on the SAME database connection
 * (and transaction) that deletes the `users` row.
 *
 * Why not `ON DELETE CASCADE`: auth's tables keep `user_id` as text (a decimal string of the app's
 * integer id, or a UUID in memory; see the create_auth_tables migration), so only `user_roles` can
 * carry a foreign key to `users`. Without a cascade, a deleted account's sessions, passkeys and
 * tokens would stay behind, and a database that hands out the same integer id again (SQLite and
 * MySQL can, after the highest id is deleted) would give them to the NEW account.
 *
 * So the app provider runs this from the framework's `resource.onWrite` hook when a `User` is
 * deleted: inside the delete's own transaction, so both happen or neither does. Call it yourself
 * when your code deletes users without going through the resource API (a command, a job):
 *
 * @example
 * ```ts
 * await db.transaction(async () => {
 *   await db.run(sql`DELETE FROM users WHERE id = ${id}`)
 *   await deleteUserAuthRows(db, id)
 * })
 * ```
 *
 * @module
 */
import type { Connection } from '@strutvane/framework/database'

/** The part of the framework's `Connection` this needs. */
export type UserDeletionConnection = Pick<Connection, 'run'>

/** Auth's tables keyed by the user's id as text (the order deletes the most sensitive first). */
const TEXT_KEYED = [
  'auth_sessions',
  'personal_access_tokens',
  'passkeys',
  'two_factor_recovery_codes',
  'auth_one_time_tokens',
  'team_members',
] as const

/**
 * Delete every auth row of `userId` (sessions, tokens, passkeys, recovery codes, one-time links,
 * team memberships, global roles) on `db`. Idempotent; resolves how many rows went.
 */
export async function deleteUserAuthRows(
  db: UserDeletionConnection,
  userId: string | number | bigint,
): Promise<number> {
  const id = String(userId)
  if (!/^[0-9A-Za-z-]{1,64}$/.test(id))
    throw new TypeError('deleteUserAuthRows: userId must be a user id (digits or a UUID)')
  // Loaded here, not at the top: `@strutvane/auth` stays importable without the ORM loaded.
  const { sql } = await import('@strutvane/framework/database')
  let removed = 0
  for (const table of TEXT_KEYED)
    removed += (await db.run(sql`DELETE FROM ${sql.id(table)} WHERE ${sql.id('user_id')} = ${id}`))
      .rowsAffected
  // `user_roles.user_id` is the integer foreign key (it also cascades on its own).
  if (/^[0-9]+$/.test(id))
    removed += (
      await db.run(sql`DELETE FROM ${sql.id('user_roles')} WHERE ${sql.id('user_id')} = ${id}`)
    ).rowsAffected
  return removed
}

/** What {@link registerUserDeletion} removes for: the identity the app runs. */
export interface UserDeletionTarget {
  /** True when auth's tables live in the app's SQL database (the `database` session driver). */
  readonly sqlStore: boolean
  /** Remove a user's auth data through the engine's own store (the in-memory driver). */
  forget(userId: string): Promise<void>
}

interface WritePayload {
  readonly resource?: unknown
  readonly type?: unknown
  readonly action?: unknown
  readonly record?: unknown
  readonly db?: unknown
}

/** A `User` resource being deleted (the skeleton's `app/models/user.model.ts`). */
function deletedUserId(payload: WritePayload): string | undefined {
  if (payload.action !== 'delete') return undefined
  if (payload.resource !== 'User' && payload.type !== 'user') return undefined
  const record = payload.record as { readonly id?: unknown } | null | undefined
  const id = record?.id
  return typeof id === 'string' || typeof id === 'number' || typeof id === 'bigint'
    ? String(id)
    : undefined
}

function isConnection(db: unknown): db is UserDeletionConnection {
  return (
    typeof db === 'object' && db !== null && typeof (db as { run?: unknown }).run === 'function'
  )
}

/**
 * Register the deletion hooks on the framework's hook registry (integration map §4): with a SQL
 * store, auth's rows go in the delete's own transaction (`resource.onWrite`; a failure rolls the
 * delete back, so it fails closed); with the in-memory store, after the commit. Returns a function
 * that removes them (tests).
 */
export function registerUserDeletion(
  hooks: {
    on(
      hook: string,
      handler: (payload: unknown) => Promise<undefined>,
      options: { readonly name: string },
    ): () => void
  },
  target: UserDeletionTarget,
): () => void {
  const offTx = hooks.on(
    'resource.onWrite',
    async (raw) => {
      const payload = raw as WritePayload
      const id = deletedUserId(payload)
      if (!target.sqlStore || id === undefined) return undefined
      if (!isConnection(payload.db))
        throw new TypeError('auth: a user was deleted without a transaction to remove its sign-ins')
      await deleteUserAuthRows(payload.db, id)
      return undefined
    },
    { name: 'auth.userDeletion' },
  )
  const offAfter = hooks.on(
    'resource.afterCommit',
    async (raw) => {
      const id = deletedUserId(raw as WritePayload)
      if (target.sqlStore || id === undefined) return undefined
      await target.forget(id)
      return undefined
    },
    { name: 'auth.userDeletionMemory' },
  )
  return () => {
    offTx()
    offAfter()
  }
}
