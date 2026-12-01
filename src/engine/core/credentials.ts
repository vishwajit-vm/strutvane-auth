/**
 * One place that removes a user's sign-in credentials, shared by every recovery path.
 *
 * Why one helper: password reset, the first mailbox proof of a never-verified account (#114) and a
 * password change in settings each have to end "everything someone else may hold". Written three
 * times, the lists drifted apart (a reset kept passkeys and TOTP, so whoever had added them before
 * the reset still got in). Here the list is written once, each caller picks only HOW MUCH goes:
 *
 * | path                          | sessions | tokens | links, devices | passkeys, 2FA        |
 * |-------------------------------|----------|--------|----------------|----------------------|
 * | password reset                | all      | all    | all            | removed              |
 * | first mailbox proof (#114)    | all      | all    | all            | removed              |
 * | change in settings            | others   | all    | all            | kept (option, below) |
 * | first password (passkey-only) | others   | all    | all            | always kept          |
 * | set by an operator (system)   | all      | all    | all            | kept                 |
 *
 * A reset or a first mailbox proof shows only that someone holds the mailbox; nothing set up before
 * it can be trusted, so second factors go too. A change in settings comes from a signed-in user who
 * just proved the current password, so second factors stay unless the app sets
 * `passwords.keepSecondFactorsOnChange: false`. A passkey-only account setting its first password
 * proved itself WITH the passkey, so it never loses it. An operator setting the password on the
 * server (`node strut auth:user:password`) signs every device out, but keeps second factors: the
 * new password is known to the operator too, so the second factor still has to stand behind it.
 *
 * Order: everything is revoked before the caller writes the new password (the store has no
 * transactions, so a failure part-way leaves fewer credentials, never a new password next to an
 * old session: fail closed). Every removed passkey emits `passkey.removed`, a cleared TOTP emits
 * `two-factor.disabled`, every token `token.revoked`. The caller mails the owner the returned list.
 *
 * @module
 */
import type { AuthRequest } from '../ports/cookies.ts'
import type { RemovedCredentials } from '../ports/mailer.ts'
import type { UserRecord } from '../ports/store.ts'
import { type AuthDeps, emit } from './deps.ts'
import { deviceCookie } from './sign-in.ts'

/** What {@link removeCredentials} removes besides sessions, tokens, links and devices. */
export interface RemoveCredentialsOptions {
  /** Keep this session (the signed-in user changing the password); every other one ends. */
  readonly keepSession?: string
  /** Also delete passkeys and clear TOTP and recovery codes. */
  readonly secondFactors: boolean
}

/** Nothing removed: the starting point of a {@link RemovedCredentials} list. */
export const NOTHING_REMOVED: RemovedCredentials = Object.freeze({
  password: false,
  passkeys: Object.freeze([]),
  twoFactor: false,
  recoveryCodes: 0,
  personalAccessTokens: Object.freeze([]),
  sessions: 0,
})

/** True when `removed` lists anything at all (an empty list is not worth a mail). */
export function removedAnything(removed: RemovedCredentials): boolean {
  return (
    removed.password ||
    removed.passkeys.length > 0 ||
    removed.twoFactor ||
    removed.recoveryCodes > 0 ||
    removed.personalAccessTokens.length > 0 ||
    removed.sessions > 0
  )
}

/**
 * Revoke `user`'s sessions, personal access tokens, outstanding reset and email links and
 * remembered devices, and (with `secondFactors`) passkeys, TOTP and recovery codes. Emits the audit
 * events and resolves what was removed. The password itself is the caller's to change, last.
 *
 * @example
 * ```ts
 * const removed = await removeCredentials(deps, req, user, { secondFactors: true })
 * await deps.store.updateUser(user.id, { passwordHash: hash })
 * ```
 */
export async function removeCredentials(
  deps: AuthDeps,
  req: AuthRequest | undefined,
  user: UserRecord,
  options: RemoveCredentialsOptions,
): Promise<RemovedCredentials> {
  // Links and remembered devices first: an old reset link must not reset the NEW password, and a
  // remembered device must not skip a second factor set up after this.
  await deps.store.deleteUserOneTime(user.id, 'password-reset')
  await deps.store.deleteUserOneTime(user.id, 'email-link')
  await deps.store.deleteUserOneTime(user.id, 'trusted-device')
  // No request when an operator sets the password on the server (system service): no browser to
  // clear a cookie in; the device rows above are what counts.
  req?.cookies.clear(deviceCookie(deps))
  const sessions = await deps.store.deleteUserSessions(user.id, options.keepSession)
  const tokens = await deps.store.listTokens(user.id)
  await deps.store.deleteUserTokens(user.id)

  let passkeys: readonly { readonly id: string; readonly name: string }[] = []
  let twoFactor = false
  let recoveryCodes = 0
  if (options.secondFactors) {
    passkeys = await deps.store.listPasskeys(user.id)
    for (const p of passkeys) await deps.store.deletePasskey(user.id, p.id)
    // Re-read: a passkey added while the list was being deleted must not survive (fail closed).
    for (const p of await deps.store.listPasskeys(user.id))
      await deps.store.deletePasskey(user.id, p.id)
    // Only a confirmed authenticator counts as "two-factor was on"; a half-set-up secret is still cleared.
    twoFactor = user.twoFactorConfirmedAt !== null
    recoveryCodes = await deps.store.countRecoveryCodes(user.id)
    await deps.store.updateUser(user.id, {
      twoFactorSecret: null,
      twoFactorConfirmedAt: null,
      twoFactorLastStep: null,
    })
    await deps.store.replaceRecoveryCodes(user.id, [])
  }

  if (sessions > 0)
    await emit(deps, req, { type: 'session.revoked', userId: user.id, count: sessions })
  for (const t of tokens)
    await emit(deps, req, { type: 'token.revoked', userId: user.id, tokenId: t.id })
  for (const p of passkeys)
    await emit(deps, req, { type: 'passkey.removed', userId: user.id, passkeyId: p.id })
  if (twoFactor) await emit(deps, req, { type: 'two-factor.disabled', userId: user.id })

  return Object.freeze({
    password: false,
    passkeys: Object.freeze(passkeys.map((p) => p.name)),
    twoFactor,
    recoveryCodes,
    personalAccessTokens: Object.freeze(tokens.map((t) => t.name)),
    sessions,
  })
}
