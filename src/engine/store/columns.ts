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

/**
 * Is this the database saying the 0.5.3 token columns do not exist (an app that has not run
 * `node strut auth:migration` + `node strut migrate` yet)? SQLite "no such column" / "has no
 * column named", PostgreSQL 42703 "does not exist", MySQL/MariaDB 1054 "Unknown column".
 */
export function isMissingTokenTeamColumn(error: unknown): boolean {
  const text =
    error instanceof Error
      ? `${error.message} ${String((error as { cause?: unknown }).cause ?? '')}`
      : String(error)
  return (
    /team_id|team_member_seq/i.test(text) &&
    /no such column|no column|does not exist|unknown column/i.test(text)
  )
}
