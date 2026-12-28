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
 * Between the write and the undo the enrollment exists for a moment, and a passkey can be used in
 * that moment (a passwordless sign-in running in parallel). So taking an enrollment back also
 * signs the account out again: every session is deleted and the credentials epoch raised, after
 * the undo (and also when the undo fails). The account is being revoked at that point anyway.
 *
 * Limits, stated:
 * - The check is not a lock: two requests of the same signed-in user, where one rotates the
 *   session (2FA confirm, a team switch), can make the other's enrollment fail, and that signs the
 *   user out. They sign in and try again; the reverse (an enrollment outliving a revocation) is
 *   what must never happen.
 * - A revocation that KEEPS a session (a password change in settings with
 *   `passwords.keepSecondFactorsOnChange: false` keeps the session that made it) keeps that
 *   session's enrollments: it is the session that just proved the password.
 * - The argument needs each store call to see committed data. An app that wraps auth's calls in
 *   one long transaction (a REPEATABLE READ snapshot) could read a deleted session as present.
 *
 * @module
 */
import { AuthError } from '../errors.ts'
import type { SessionRecord } from '../ports/store.ts'
import type { AuthDeps } from './deps.ts'
import { epochOf } from './sessions.ts'

/**
 * Whether `session` still stands: its row exists, its user exists, and it carries the user's
 * current credentials epoch.
 *
 * @example
 * if (!(await sessionStillStands(deps, active.session))) throw new AuthError('unauthenticated')
 */
export async function sessionStillStands(deps: AuthDeps, session: SessionRecord): Promise<boolean> {
  const stored = await deps.store.findSession(session.digest)
  if (!stored) return false
  const user = await deps.store.findUserById(stored.userId)
  return user !== undefined && epochOf(stored) === epochOf(user)
}

/**
 * Keep an enrollment `session` just wrote, or take it back: when the session no longer stands
 * (a revocation ran meanwhile), run `undo`, sign the account out again (every session deleted,
 * credentials epoch raised, also when `undo` fails) and throw `unauthenticated`. Call it AFTER
 * the write and BEFORE anything is returned or announced (an event, a mail, recovery codes shown).
 *
 * @throws {AuthError} `unauthenticated` once `undo` has run; `undo`'s own error if it failed.
 * @example
 * ```ts
 * await deps.store.addPasskey(record)
 * await keepEnrollment(deps, active.session, () => deps.store.deletePasskey(user.id, record.id))
 * ```
 */
export async function keepEnrollment(
  deps: AuthDeps,
  session: SessionRecord,
  undo: () => Promise<void>,
): Promise<void> {
  if (await sessionStillStands(deps, session)) return
  try {
    await undo()
  } finally {
    // A session started with the enrollment while it existed (a parallel passkey sign-in) ends
    // too: deleted, and retired by the epoch if its row is written later.
    await deps.store.deleteUserSessions(session.userId)
    await deps.store.bumpCredentialsEpoch?.(session.userId)
  }
  throw new AuthError('unauthenticated')
}
