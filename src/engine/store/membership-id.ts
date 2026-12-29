/**
 * The per-membership id (auth#32): what a team-bound personal access token is bound to.
 *
 * Every `team_members` row gets its own random id when it is inserted
 * (`team_members.membership_id`). A role change keeps it; a removal deletes it with the row, and
 * adding the member back inserts a new row with a NEW id. A token bound to a team records the id
 * of the membership it was bound through (`personal_access_tokens.team_membership_id`) and acts in
 * the team only while the member's current row carries that same id.
 *
 * Why not the row key (`team_members.seq`, what 0.5.3 to 0.5.7 compared): an auto-increment
 * counter is the database's, and some setups hand a number out again (an old MySQL recomputing
 * it after a restart, a sequence reset, a rebuilt or restored table). A random id does not depend
 * on any counter, and a unique index makes a repeat impossible: the insert fails instead.
 *
 * Generated in the app with `crypto.randomUUID()` (a version 4 UUID: 122 bits from the operating
 * system's CSPRNG), never by the database: the three engines have no common random default, and
 * MySQL's `UUID()` is time-based. Not version 7: its time prefix says when the member joined and
 * nothing here needs ordering.
 *
 * One concept per file: the id, its column names, the reader, the "not migrated yet" check and
 * its one-time warning, shared by every store.
 *
 * @module
 */
import { randomUUID } from 'node:crypto'
import type { AuthLogger } from '../ports/events.ts'
import { isMissingColumn } from './columns.ts'

/** `team_members.membership_id`: the membership's own random id. */
export const MEMBERSHIP_ID_COLUMN = 'membership_id'

/** `personal_access_tokens.team_membership_id`: the membership a bound token was bound through. */
export const TOKEN_MEMBERSHIP_COLUMN = 'team_membership_id'

/** A canonical, lowercase UUID: the only shape a membership id is read back as. */
const MEMBERSHIP_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/**
 * A new membership id: a lowercase version 4 UUID (`crypto.randomUUID()`).
 *
 * @example
 * newMembershipId() // '3b241101-e2bb-4255-8caf-4136c566a962'
 */
export function newMembershipId(): string {
  return randomUUID()
}

/**
 * A stored membership id, or `null` for absent (the column is not migrated yet), NULL (a row made
 * before the migration) or anything that is not a canonical lowercase UUID. `null` never matches:
 * a token or membership without an id never binds (fail closed).
 *
 * @example
 * membershipIdOf('3b241101-e2bb-4255-8caf-4136c566a962') // the same string
 * membershipIdOf(null) // null
 */
export function membershipIdOf(value: unknown): string | null {
  return typeof value === 'string' && MEMBERSHIP_ID.test(value) ? value : null
}

/**
 * Is this the database saying a membership id column does not exist (an app that upgraded auth
 * but has not run `node strut auth:migration` + `node strut migrate` yet)? See
 * {@link isMissingColumn} for how that is decided.
 *
 * @example
 * isMissingMembershipColumn(Object.assign(new Error('column "membership_id" does not exist'), { code: '42703' })) // true
 */
export function isMissingMembershipColumn(error: unknown): boolean {
  return isMissingColumn(error, [MEMBERSHIP_ID_COLUMN, TOKEN_MEMBERSHIP_COLUMN])
}

/**
 * Run a membership write first WITH the `membership_id` column; when the database says the column
 * does not exist, warn once and run it again without (memberships keep working before the
 * migration; only binding a token to a team needs the id). `write` must be safe to run twice:
 * the first attempt failed as a whole (its transaction, if any, rolled back).
 *
 * @example
 * await withMembershipColumn((withId) => insertMember(withId), warnOnce)
 */
export async function withMembershipColumn<T>(
  write: (withId: boolean) => Promise<T>,
  warn: () => void,
): Promise<T> {
  try {
    return await write(true)
  } catch (error) {
    if (!isMissingMembershipColumn(error)) throw error
    warn()
    return write(false)
  }
}

/**
 * A one-time warning for a database without the membership id columns: teams work, tokens bound
 * to a team are refused, and binding a new one says to migrate. Said once per store.
 */
export function membershipIdMissingWarning(logger: AuthLogger | undefined): () => void {
  let warned = false
  return () => {
    if (warned) return
    warned = true
    logger?.warn(
      'auth: team_members.membership_id is missing; run node strut auth:migration then node strut migrate (teams work; API tokens bound to a team are refused until then)',
    )
  }
}
