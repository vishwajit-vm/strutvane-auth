/**
 * Password reset (Laravel's password broker, with v1's stricter defaults).
 *
 * - The request answers the same for known and unknown emails, and the lookup, the token write
 *   and the mail all happen in the background, so neither the body nor the timing reveals an
 *   account. The mail goes to the
 *   STORED address, never the typed one (review F-08).
 * - The token is 256 random bits, stored only as a keyed digest, valid for 60 minutes, single-use
 *   (atomic consume), and dies when the password changes by any route.
 * - A completed reset signs out EVERYWHERE and removes every other way in: every session, every
 *   personal access token, every remembered device, every other reset or email link, every
 *   passkey, the authenticator app (TOTP) and its recovery codes (core/credentials.ts). A reset
 *   proves only that someone holds the mailbox, so nothing set up before it is trusted. The owner
 *   is mailed the list of what was removed. It does not sign the requester in.
 *
 * @module
 */

import { removeCredentials } from '../core/credentials.ts'
import { type AuthDeps, accountKey, emit, requireFeature, sendMail } from '../core/deps.ts'
import { randomSecret } from '../crypto/random.ts'
import { AuthError } from '../errors.ts'
import { rateLimitSubject } from '../limits/ip.ts'
import { parseEmail } from '../password/email.ts'
import { assertPasswordAllowed } from '../password/rules.ts'
import type { AuthRequest } from '../ports/cookies.ts'
import { parseSecret } from '../tokens/formats.ts'

/** Password reset operations (part of the `passwordReset` feature, which follows `password`). */
export interface PasswordResetService {
  /**
   * Mail a reset link if the account exists. Always resolves `{ status: 'sent' }`.
   *
   * @example
   * ```ts
   * await auth.passwordReset.request(req, { email: 'ada@acme.test' })
   * ```
   */
  request(
    req: AuthRequest,
    input: { readonly email: unknown },
  ): Promise<{ readonly status: 'sent' }>
  /**
   * Set a new password with the token from the link.
   *
   * @example
   * ```ts
   * await auth.passwordReset.reset(req, { token: params.token, password: body.password })
   * ```
   */
  reset(
    req: AuthRequest,
    input: { readonly token: unknown; readonly password: unknown },
  ): Promise<void>
}

/** Build the {@link PasswordResetService}. */
export function passwordResetService(deps: AuthDeps): PasswordResetService {
  const { limits } = deps.config
  return {
    async request(req, input) {
      requireFeature(deps, 'passwordReset')
      const email = parseEmail(input.email)
      if (email === undefined)
        throw new AuthError('validation_failed', { issues: [{ field: 'email', code: 'invalid' }] })
      const retry = await deps.limiter.hit([
        [`reset:ip:${rateLimitSubject(req.ip)}`, limits.resetPerIp],
        [`reset:acct:${accountKey(deps, email)}`, limits.resetPerAccount],
      ])
      if (retry !== undefined) throw new AuthError('rate_limited', { retryAfterSeconds: retry })
      // The lookup, the write and the mail all run AFTER the response, for a known and an unknown
      // address alike: the request does the same work either way, so its timing says nothing about
      // whether the account exists. A failure is logged by the background runner (ids only).
      deps.background.run('password-reset', async () => {
        const user = await deps.store.findUserByEmail(email)
        if (!user) return
        const token = randomSecret()
        const now = deps.clock.now()
        await deps.store.putOneTime({
          digest: deps.keys.digest('password-reset', token),
          purpose: 'password-reset',
          userId: user.id,
          payload: {},
          createdAt: now,
          expiresAt: now + deps.config.links.passwordResetMs,
        })
        sendMail(deps, {
          kind: 'password-reset',
          to: user.email,
          userId: user.id,
          url: `${deps.config.appUrl}/reset-password/${token}`,
        })
      })
      return { status: 'sent' }
    },

    async reset(req, input) {
      requireFeature(deps, 'passwordReset')
      const retry = await deps.limiter.hit([
        [`reset-complete:ip:${rateLimitSubject(req.ip)}`, limits.resetPerIp],
      ])
      if (retry !== undefined) throw new AuthError('rate_limited', { retryAfterSeconds: retry })
      const token = parseSecret(input.token)
      if (token === undefined) throw new AuthError('invalid_token')
      const digest = deps.keys.digest('password-reset', token)
      const found = await deps.store.findOneTime(digest, 'password-reset')
      if (!found || found.expiresAt <= deps.clock.now() || found.userId === null)
        throw new AuthError('invalid_token')
      // Validate the new password BEFORE consuming, so a too-short password does not burn the link.
      const password = await assertPasswordAllowed(input.password, {
        min: deps.config.passwords.min,
        max: deps.config.passwords.max,
        check: deps.passwordCheck,
        onUnknown: deps.passwordCheckOnUnknown,
        logger: deps.logger,
      })
      const hash = await deps.hasher.hash(password)
      // Single use, atomically: of two concurrent submissions exactly one gets here.
      const consumed = await deps.store.consumeOneTime(digest, 'password-reset')
      // Re-check the expiry AT the consume: hashing and the breach check ran since the lookup, and
      // the link may have expired meanwhile (consumed either way, so it cannot be retried).
      if (!consumed || consumed.userId === null || consumed.expiresAt <= deps.clock.now())
        throw new AuthError('invalid_token')
      const user = await deps.store.findUserById(consumed.userId)
      if (!user) throw new AuthError('invalid_token')
      // Revoke FIRST, set the password LAST: the store has no transactions, so if it fails
      // part-way the account is left with the old password and fewer credentials (fail closed),
      // never with the new password while someone else's sessions, tokens or second factors
      // survive. A reset proves only the mailbox, so passkeys and TOTP go too (core/credentials.ts).
      const removed = await removeCredentials(deps, req, user, { secondFactors: true })
      // A reset proves the mailbox AND sets an owner-chosen password, after revoking everything:
      // exactly the #114 remedy, so it also verifies a never-verified address.
      const verifies = deps.config.features.emailVerification && user.emailVerifiedAt === null
      await deps.store.updateUser(
        user.id,
        verifies
          ? { passwordHash: hash, emailVerifiedAt: deps.clock.now() }
          : { passwordHash: hash },
      )
      // A reset proves control of the mailbox: lift a password lockout on this account.
      await deps.lockout.succeed(`login:${accountKey(deps, user.email)}`)
      if (verifies) await emit(deps, req, { type: 'email.verified', userId: user.id })
      await emit(deps, req, { type: 'password.changed', userId: user.id, via: 'reset' })
      sendMail(deps, {
        kind: 'password-changed',
        to: user.email,
        userId: user.id,
        via: 'reset',
        removed,
      })
    },
  }
}
