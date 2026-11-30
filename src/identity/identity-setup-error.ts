/**
 * The error a persistent identity store raises when it cannot start (no `APP_KEY`, missing
 * tables, an invalid database setting). Its own file so the modules that raise it share one class
 * without importing each other. Callers import it from `app-identity.ts` or `@strutvane/auth/admin`.
 *
 * @module
 */

/**
 * Thrown when the persistent identity cannot start; the message names the fix.
 *
 * @example
 * if (error instanceof IdentitySetupError) out.warn(error.message) // exit 3
 */
export class IdentitySetupError extends Error {
  override readonly name = 'IdentitySetupError'
}
