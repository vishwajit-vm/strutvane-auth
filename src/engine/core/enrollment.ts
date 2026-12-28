/**
 * Second-factor enrollments that finish after a revocation are taken back.
 *
 * An enrollment (a new TOTP secret, its confirmation, new recovery codes, a new passkey) is
 * written by a request that checked its session at the START. If the account's credentials are
 * revoked while that request runs (a second-factor reset, a password reset, a sign-out
 * everywhere: `removeCredentials`), its write can land AFTER the revocation's deletes, and the
 * credentials epoch does not help: it retires sessions and tokens, not factors.
 *
 * So every enrollment writes first and then calls {@link keepEnrollment}: if the session that
 * asked for it no longer stands (its row is gone, or the user's credentials epoch has moved on),
 * the enrollment's own `undo` runs and the request fails `unauthenticated`. Why this closes the
 * race: `removeCredentials` deletes the sessions BEFORE it removes second factors. An enrollment
 * written before that removal is removed by it; one written after it was written after the
 * sessions were deleted, so its check sees the session gone and undoes it. This needs no
 * transaction and no epoch support in the store (the session row is enough), so a custom store
 * gets it too.
 *
 * Between the write and the undo a PASSKEY exists for a moment, and it can be used in that
 * moment (a passwordless sign-in running in parallel). So when a passkey is taken back after a
 * real revocation, the account is signed out again: every session deleted and the credentials
 * epoch raised (which also retires every personal access token issued under the old epoch). A
 * TOTP secret or recovery codes can't start a session on their own, so those are only undone.
 *
 * What counts as a real revocation ({@link sessionStanding}): the session row is gone and no
 * rotated successor of it exists (the same sign-in: every field rotation copies, such as
 * `createdAt`, `expiresAt`, method and address, equal; the current epoch),
 * or its epoch no longer matches the user's. A rotation by the user's own request (a team switch,
 * a 2FA confirmation) is not one: the enrollment still fails (the user tries again), but nobody
 * is signed out and no token is retired.
 *
 * Limits, stated:
 * - A revocation that KEEPS a session (a password change in settings with
 *   `passwords.keepSecondFactorsOnChange: false` keeps the session that made it) keeps that
 *   session's enrollments: it is the session that just proved the password.
 * - A fresh sign-in in the same browser while a passkey registration runs replaces the session
 *   with an unrelated one, which reads as a revocation: the account is signed out once.
 * - On a store without credentials epochs, a rotation that races a revocation can leave a
 *   successor row (a known limit of such stores); the passkey is still undone, but nobody is
 *   signed out then.
 * - The argument needs each store call to see committed data. An app that wraps auth's calls in
 *   one long transaction (a REPEATABLE READ snapshot) could read a deleted session as present.
 *
 * @module
 */
import { AuthError } from '../errors.ts'
import type { SessionRecord } from '../ports/store.ts'
import type { AuthDeps } from './deps.ts'
import { epochOf } from './sessions.ts'

/** What became of the session an enrollment ran under (see {@link sessionStanding}). */
export type SessionStanding = 'stands' | 'rotated' | 'revoked'

/**
 * What became of `session` (the row an enrollment request started from):
 * - `stands`: its row exists and carries the user's current credentials epoch;
 * - `rotated`: its row is gone, but a successor from the same sign-in (every field rotation
 *   copies is equal, and it carries the user's current epoch) exists: the user's own request
 *   rotated it;
 * - `revoked`: anything else (deleted with no successor, epoch moved, user gone).
 *
 * @example
 * if ((await sessionStanding(deps, active.session)) !== 'stands') throw new AuthError('unauthenticated')
 */
export async function sessionStanding(
  deps: AuthDeps,
  session: SessionRecord,
): Promise<SessionStanding> {
  const stored = await deps.store.findSession(session.digest)
  const user = await deps.store.findUserById(session.userId)
  if (!user) return 'revoked'
  if (stored) return epochOf(stored) === epochOf(user) ? 'stands' : 'revoked'
  const successor = (await deps.store.listUserSessions(user.id)).some(
    (row) => sameSignIn(row, session) && epochOf(row) === epochOf(user),
  )
  return successor ? 'rotated' : 'revoked'
}

/**
 * Whether `row` is `session` after a rotation: rotation copies every field but the digest, the
 * last-seen time and the epoch, so a fresh sign-in (a new `createdAt`, its own method, address
 * and expiry) does not pass for one, even in the same millisecond.
 */
function sameSignIn(row: SessionRecord, session: SessionRecord): boolean {
  return (
    row.state === session.state &&
    row.createdAt === session.createdAt &&
    row.expiresAt === session.expiresAt &&
    row.method === session.method &&
    row.remember === session.remember &&
    row.impersonatorId === session.impersonatorId &&
    row.ip === session.ip &&
    row.userAgent === session.userAgent
  )
}

/** Options for {@link keepEnrollment}. */
export interface KeepEnrollmentOptions {
  /**
   * The enrollment can start a session by itself (a passkey): after a real revocation, sign the
   * account out again once it is undone (sessions deleted, credentials epoch raised, which also
   * retires personal access tokens).
   */
  readonly signsIn?: boolean
}

/**
 * Keep an enrollment `session` just wrote, or take it back: when the session no longer stands,
 * run `undo` and throw `unauthenticated`. With `signsIn` and a real revocation (not a rotation),
 * the account is also signed out again, even when `undo` fails. Call it AFTER the write and
 * BEFORE anything is returned or announced (an event, a mail, recovery codes shown).
 *
 * @throws {AuthError} `unauthenticated` once `undo` has run; `undo`'s own error if it failed.
 * @example
 * ```ts
 * await deps.store.addPasskey(record)
 * await keepEnrollment(deps, active.session, () => remove(record.id), { signsIn: true })
 * ```
 */
export async function keepEnrollment(
  deps: AuthDeps,
  session: SessionRecord,
  undo: () => Promise<void>,
  options: KeepEnrollmentOptions = {},
): Promise<void> {
  const standing = await sessionStanding(deps, session)
  if (standing === 'stands') return
  try {
    await undo()
  } finally {
    // A session started with the passkey while it existed (a parallel sign-in) ends too: deleted,
    // and retired by the epoch if its row is written later. Not after a mere rotation. Looked at
    // again after the undo: a revocation whose epoch bump landed while the passkey still existed
    // (a rotation having made the first look read `rotated`) shows by now.
    if (
      options.signsIn === true &&
      (standing === 'revoked' || (await sessionStanding(deps, session)) === 'revoked')
    ) {
      await deps.store.deleteUserSessions(session.userId)
      await deps.store.bumpCredentialsEpoch?.(session.userId)
    }
  }
  throw new AuthError('unauthenticated')
}
