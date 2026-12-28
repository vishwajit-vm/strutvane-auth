/**
 * Column readers shared by the SQL stores (SQLite, PostgreSQL, MySQL/MariaDB) for the columns
 * auth 0.5.3 added: `personal_access_tokens.team_id` / `team_member_seq` (a token's team
 * binding, B-19) and the `team_members.seq` key the binding refers to. One place, so the three
 * stores read "absent", NULL and driver-specific integer types the same way. Also the 0.5.7
 * credentials epoch column (`credentials_epoch` on `users`, `auth_sessions`, `personal_access_tokens`).
 *
 * @module
 */
import type { AuthLogger } from '../ports/events.ts'

/** `team_id` of a token row: absent (column not migrated yet), NULL or empty all mean no team. */
export const teamIdOf = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? value : null

/**
 * An auto-increment key as a number (`team_members.seq`, `personal_access_tokens.team_member_seq`),
 * or `null` for absent/NULL/anything that is not a safe integer. Drivers hand these back as
 * numbers, bigints or numeric strings (PostgreSQL int8, MySQL BIGINT).
 */
export function seqOf(value: unknown): number | null {
  const n =
    typeof value === 'number'
      ? value
      : typeof value === 'bigint'
        ? Number(value)
        : typeof value === 'string' && /^\d{1,16}$/.test(value)
          ? Number(value)
          : Number.NaN
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

/**
 * A credentials epoch column (auth 0.5.7) as a number: absent (not migrated) or NULL is 0.
 * Drivers hand a BIGINT back as a number, a bigint or a numeric string.
 */
export function epochOf(value: unknown): number {
  const n =
    typeof value === 'number'
      ? value
      : typeof value === 'bigint'
        ? Number(value)
        : typeof value === 'string' && /^\d{1,16}$/.test(value)
          ? Number(value)
          : 0
  return Number.isSafeInteger(n) && n > 0 ? n : 0
}

/** The two columns auth 0.5.3 added to `personal_access_tokens`. */
const TOKEN_TEAM_COLUMNS = ['team_id', 'team_member_seq'] as const

/**
 * Is this the database saying one of `columns` does not exist (an app that has not run
 * `node strut auth:migration` + `node strut migrate` yet)? Decided by the driver's error code, not
 * by free text: PostgreSQL SQLSTATE `42703` (undefined column), MySQL/MariaDB errno `1054`
 * (`ER_BAD_FIELD_ERROR`), node:sqlite `ERR_SQLITE_ERROR` with SQLite's exact "no such column" /
 * "has no column named" message; and in every case only when the column named is one of
 * `columns`. The error and its `cause` chain are checked (drivers and the ORM wrap errors).
 *
 * @example
 * isMissingColumn(Object.assign(new Error('column "team_id" does not exist'), { code: '42703' }), ['team_id']) // true
 */
export function isMissingColumn(error: unknown, columns: readonly string[]): boolean {
  const names = columns.join('|')
  const named = new RegExp(`(?:^|[^a-z0-9_])(?:${names})(?:$|[^a-z0-9_])`, 'i')
  const sqlite = new RegExp(
    `^(?:no such column: |table \\w+ has no column named )(?:\\w+\\.)?(?:${names})$`,
  )
  let current: unknown = error
  for (let depth = 0; depth < 5 && current instanceof Error; depth++) {
    const { code, errno } = current as { readonly code?: unknown; readonly errno?: unknown }
    const message = current.message
    if (code === '42703' && named.test(message)) return true
    if ((errno === 1054 || code === 'ER_BAD_FIELD_ERROR') && named.test(message)) return true
    if (code === 'ERR_SQLITE_ERROR' && sqlite.test(message)) return true
    current = (current as { readonly cause?: unknown }).cause
  }
  return false
}

/**
 * Is this the database saying the 0.5.3 token columns do not exist? ({@link isMissingColumn} for
 * `team_id` / `team_member_seq`.)
 *
 * @example
 * isMissingTokenTeamColumn(Object.assign(new Error('column "team_id" does not exist'), { code: '42703' })) // true
 */
export function isMissingTokenTeamColumn(error: unknown): boolean {
  return isMissingColumn(error, TOKEN_TEAM_COLUMNS)
}

/** The 0.5.7 credentials epoch column, on `users`, `auth_sessions` and `personal_access_tokens`. */
export const EPOCH_COLUMN = 'credentials_epoch'

/**
 * A one-time warning for a database without the 0.5.7 epoch column: revocation still deletes
 * sessions and tokens, but without the epoch check. Said once per store, never per request.
 */
export function epochMissingWarning(logger: AuthLogger | undefined): () => void {
  let warned = false
  return () => {
    if (warned) return
    warned = true
    logger?.warn(
      'auth: users.credentials_epoch is missing; run node strut auth:migration then node strut migrate (revocation works, without the epoch check)',
    )
  }
}
