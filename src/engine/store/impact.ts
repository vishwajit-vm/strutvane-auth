/**
 * The counts behind `node strut auth:kit`'s downgrade rules (RFC-0030 §2.2), shared by the
 * SQLite and PostgreSQL stores (the MySQL store builds the same query from framework `sql`
 * fragments, and the memory store counts its maps).
 *
 * Only booleans (the switches) shape the SQL text; the one value, `now`, is a bound parameter.
 * The users table belongs to the app (decision #2): its `id` is the database's integer, while
 * auth's tables hold user ids as text, so the passkey check compares through the given
 * `userIdText` expression (a cast on PostgreSQL, where text = bigint is an error).
 *
 * @module
 */
import type { CredentialImpact, CredentialImpactInput, WaysIn } from '../ports/store.ts'

/**
 * A SQL condition over `users u`: "this user has a way in" under `ways`.
 *
 * @example
 * wayInCondition({ password: true, passkeys: false, emailLink: false }, 'EXISTS (…)') // '(u.password IS NOT NULL)'
 */
export function wayInCondition(ways: WaysIn, hasPasskey: string): string {
  return wayIn(
    ways,
    { password: 'u.password IS NOT NULL', passkey: hasPasskey, always: '1 = 1', never: '1 = 0' },
    (terms) => `(${terms.join(' OR ')})`,
  )
}

/**
 * The "has a way in" rule over any condition type (SQL text here, framework `sql` fragments in
 * the MySQL store), so the rule is written once.
 *
 * @example
 * wayIn(ways, { password: 'p', passkey: 'k', always: 'T', never: 'F' }, (t) => t.join('|'))
 */
export function wayIn<T>(
  ways: WaysIn,
  parts: { readonly password: T; readonly passkey: T; readonly always: T; readonly never: T },
  any: (terms: readonly T[]) => T,
): T {
  // Email links reach every account (the engine's own rule, core/sign-in-methods.ts).
  if (ways.emailLink) return parts.always
  const terms: T[] = []
  if (ways.password) terms.push(parts.password)
  if (ways.passkeys) terms.push(parts.passkey)
  return terms.length === 0 ? parts.never : any(terms)
}

/**
 * One statement returning every count of {@link CredentialImpact} as a single row, with `now`
 * as its only parameter.
 *
 * @example
 * credentialImpactSql(input, { userIdText: 'CAST(u.id AS TEXT)', placeholder: '$1' })
 */
export function credentialImpactSql(
  input: Pick<CredentialImpactInput, 'before' | 'after'>,
  dialect: { readonly userIdText: string; readonly placeholder: string },
): string {
  const hasPasskey = `EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = ${dialect.userIdText})`
  const before = wayInCondition(input.before, hasPasskey)
  const after = wayInCondition(input.after, hasPasskey)
  return [
    'SELECT',
    '(SELECT COUNT(*) FROM users u WHERE u.two_factor_confirmed_at IS NOT NULL AND u.two_factor_secret IS NOT NULL) AS two_factor_users,',
    '(SELECT COUNT(DISTINCT user_id) FROM passkeys) AS passkey_users,',
    `(SELECT COUNT(*) FROM users u WHERE ${before} AND NOT ${after}) AS stranded_users,`,
    `(SELECT COUNT(*) FROM personal_access_tokens WHERE expires_at IS NULL OR expires_at > ${dialect.placeholder}) AS live_tokens,`,
    '(SELECT COUNT(*) FROM teams) AS teams,',
    '(SELECT COUNT(*) FROM team_members) AS team_members',
  ].join(' ')
}

/** A count column as a number (drivers return numbers, bigints or numeric strings). */
function count(row: Readonly<Record<string, unknown>> | undefined, column: string): number {
  const value = row?.[column]
  const n =
    typeof value === 'number' || typeof value === 'bigint'
      ? Number(value)
      : typeof value === 'string' && /^\d+$/.test(value)
        ? Number(value)
        : Number.NaN
  if (!Number.isSafeInteger(n) || n < 0)
    throw new TypeError(`credential impact: ${column} is not a count`)
  return n
}

/**
 * The row of {@link credentialImpactSql} as counts. Anything that is not a count throws: a
 * wrong number here would let a downgrade through that should be refused.
 */
export function credentialImpactFrom(
  row: Readonly<Record<string, unknown>> | undefined,
): CredentialImpact {
  return Object.freeze({
    twoFactorUsers: count(row, 'two_factor_users'),
    passkeyUsers: count(row, 'passkey_users'),
    strandedUsers: count(row, 'stranded_users'),
    liveTokens: count(row, 'live_tokens'),
    teams: count(row, 'teams'),
    teamMembers: count(row, 'team_members'),
  })
}
