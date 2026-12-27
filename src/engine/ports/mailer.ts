/**
 * The mailer port: the framework renders and queues these (Laravel's queued notifications).
 *
 * Why a closed union instead of "send any template": the set of auth mails is part of the security
 * design. Each mail goes to the STORED address of the account (never the address the requester
 * typed, so case/accent look-alikes cannot redirect a reset; review F-08), and each carries exactly
 * one secret URL.
 *
 * @module
 */

/**
 * What a recovery path removed, for the owner's mail. Names and counts only, never a secret: a
 * passkey's or token's NAME is the label the owner gave it, so they can recognise it.
 */
export interface RemovedCredentials {
  /** A password set before the mailbox was proven was cleared (the owner sets a new one). */
  readonly password: boolean
  /** Names of the passkeys deleted. */
  readonly passkeys: readonly string[]
  /** A confirmed authenticator app (TOTP) was turned off. */
  readonly twoFactor: boolean
  /** How many unused recovery codes were deleted. */
  readonly recoveryCodes: number
  /** Names of the personal access tokens revoked. */
  readonly personalAccessTokens: readonly string[]
  /** How many sessions were signed out. */
  readonly sessions: number
}

/** Every mail the auth core sends. `url` is absolute and secret: never log it. */
export type AuthMail =
  | {
      readonly kind: 'password-reset'
      readonly to: string
      readonly userId: string
      readonly url: string
    }
  | {
      readonly kind: 'verify-email'
      readonly to: string
      readonly userId: string
      readonly url: string
    }
  | {
      readonly kind: 'email-link'
      readonly to: string
      readonly userId: string
      readonly url: string
    }
  | {
      /** Someone tried to register with an address that already has an account. */
      readonly kind: 'registration-attempt'
      readonly to: string
      readonly userId: string
    }
  | {
      /**
       * The password was changed (in settings, by a reset link, or by an operator on the server:
       * `system`, `node strut auth:user:password`). `removed` lists everything that was signed out
       * or deleted with it, so the owner can spot anything they did not expect.
       */
      readonly kind: 'password-changed'
      readonly to: string
      readonly userId: string
      readonly via: 'settings' | 'reset' | 'system'
      readonly removed: RemovedCredentials
    }
  | {
      /**
       * Credentials were removed without a password change: the first proof of the mailbox of a
       * never-verified account removed what had been set up before it (a password, passkeys,
       * sessions…; CONSISTENCY #114), or an operator reset second factors or signed the account
       * out everywhere from the server (`node strut auth:recover`, RFC-0030). Sent only when
       * something was.
       */
      readonly kind: 'credentials-removed'
      readonly to: string
      readonly userId: string
      readonly removed: RemovedCredentials
    }
  | {
      readonly kind: 'team-invitation'
      readonly to: string
      readonly teamName: string
      readonly role: string
      readonly url: string
    }

/**
 * Sends (or queues) one auth mail. Failures are reported to the logger and never change the HTTP
 * response, because a response that depends on delivery leaks whether the account exists.
 *
 * @example
 * ```ts
 * const mailer: AuthMailer = { send: (mail) => queue.dispatch(new SendAuthMail(mail)) }
 * ```
 */
export interface AuthMailer {
  send(mail: AuthMail): Promise<void>
}
