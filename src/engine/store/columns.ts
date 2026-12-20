/**
 * Column readers shared by the SQL stores (SQLite, PostgreSQL, MySQL/MariaDB) for the columns
 * auth 0.5.3 added: `personal_access_tokens.team_id` / `team_member_seq` (a token's team
 * binding, B-19) and the `team_members.seq` key the binding refers to. One place, so the three
 * stores read "absent", NULL and driver-specific integer types the same way.
 *
 * @module
 */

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

/** The two columns auth 0.5.3 added to `personal_access_tokens`, as a whole word. */
const TOKEN_TEAM_COLUMN = /(?:^|[^a-z0-9_])(?:team_id|team_member_seq)(?:$|[^a-z0-9_])/i

/** node:sqlite's two "missing column" messages, naming one of the 0.5.3 columns. */
const SQLITE_MISSING_COLUMN =
  /^(?:no such column: |table personal_access_tokens has no column named )(?:team_id|team_member_seq)$/

/**
 * Is this the database saying the 0.5.3 token columns do not exist (an app that has not run
 * `node strut auth:migration` + `node strut migrate` yet)? Decided by the driver's error code, not
 * by free text: PostgreSQL SQLSTATE `42703` (undefined column), MySQL/MariaDB errno `1054`
 * (`ER_BAD_FIELD_ERROR`), node:sqlite `ERR_SQLITE_ERROR` with SQLite's exact "no such column" /
 * "has no column named" message; and in every case only when the column named is one of the two
 * 0.5.3 columns. The error and its `cause` chain are checked (drivers and the ORM wrap errors).
 *
 * @example
 * isMissingTokenTeamColumn(Object.assign(new Error('column "team_id" does not exist'), { code: '42703' })) // true
 */
export function isMissingTokenTeamColumn(error: unknown): boolean {
  let current: unknown = error
  for (let depth = 0; depth < 5 && current instanceof Error; depth++) {
    const { code, errno } = current as { readonly code?: unknown; readonly errno?: unknown }
    const message = current.message
    if (code === '42703' && TOKEN_TEAM_COLUMN.test(message)) return true
    if ((errno === 1054 || code === 'ER_BAD_FIELD_ERROR') && TOKEN_TEAM_COLUMN.test(message))
      return true
    if (code === 'ERR_SQLITE_ERROR' && SQLITE_MISSING_COLUMN.test(message)) return true
    current = (current as { readonly cause?: unknown }).cause
  }
  return false
}
