/**
 * The error the admin API (`@strutvane/auth/admin`) throws for an expected refusal: an unknown
 * email, a refused password, a taken address. Its own file so every part of the admin API (the
 * account and token operations in `admin.ts`, recovery in `recovery-admin.ts`) throws the same
 * class without importing each other; `admin.ts` re-exports it.
 *
 * @module
 */
import type { IdentityErrorCode } from './identity/engine.ts'

/** One field problem of an {@link IdentityAdminError} (`{ field: 'password', code: 'too_short' }`). */
export interface IdentityAdminIssue {
  readonly field: string
  readonly code: string
}

/**
 * An engine refusal, with its stable code (and, for a refused password, the field issues). The
 * message says how to fix it and never contains a secret.
 *
 * @example
 * throw new IdentityAdminError('validation_failed', 'No account has the email ada@acme.test.')
 */
export class IdentityAdminError extends Error {
  override readonly name = 'IdentityAdminError'
  readonly code: IdentityErrorCode
  readonly issues: readonly IdentityAdminIssue[]
  constructor(
    code: IdentityErrorCode,
    message: string,
    issues: readonly IdentityAdminIssue[] = [],
  ) {
    super(`${message} (${code})`)
    this.code = code
    this.issues = Object.freeze([...issues])
  }
}
