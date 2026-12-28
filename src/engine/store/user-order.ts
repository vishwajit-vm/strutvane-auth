/**
 * One order for user ids across stores, so a list of users reads the same on every engine.
 *
 * Ids are the `users` table's key: integers on the skeleton's table (as decimal strings) or
 * UUIDs. A plain string sort would put `"10"` before `"9"`; comparing the length first keeps
 * integer ids in numeric order, and equal-length ids (every UUID, integers of the same width)
 * fall back to a byte-wise comparison, which is what `ORDER BY` gives on PostgreSQL and SQLite
 * for those keys.
 *
 * @module
 */

/**
 * Compare two user ids: shorter first, then byte-wise.
 *
 * @example
 * ['10', '9', '2'].sort(byUserId) // ['2', '9', '10']
 */
export function byUserId(a: string, b: string): number {
  if (a.length !== b.length) return a.length - b.length
  return a < b ? -1 : a > b ? 1 : 0
}
