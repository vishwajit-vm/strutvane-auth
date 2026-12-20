/**
 * "Keep at least one way to sign in" (auth#35): the rule every removal of a sign-in credential
 * goes through, for the user's own settings and for operators.
 *
 * Which ways in count depends on the app's config, so the service decides it and the store
 * applies it atomically (`AuthStore.deletePasskeyKeepingSignIn`):
 * - a **password** counts only with `features.password` on (a stored hash is no way in when the
 *   app offers no password sign-in);
 * - **another passkey** counts (passkeys are on, or there would be nothing to remove);
 * - with **`features.emailLink`** on, every account can always sign in by a link to its email
 *   address, so no removal can strand it and the guard does not apply. If the app later turns
 *   email links off, accounts without a password or passkey are stranded anyway; that is the
 *   app's choice, not a removal's;
 * - a **linked social account** (RFC-0025) joins {@link SignInCredential} when it lands.
 *
 * A password reset by email is deliberately NOT a way in here: it is recovery, and the issue this
 * guard fixes is exactly "the only way back was a reset".
 *
 * @module
 */
import type { PasskeyRemoval, SignInCredential } from '../ports/store.ts'
import type { AuthDeps } from './deps.ts'

/**
 * The stored credentials that let a user in under this app's config.
 *
 * @example
 * countedWaysIn(deps) // ['password', 'passkey'] with password sign-in and passkeys on
 */
export function countedWaysIn(deps: AuthDeps): readonly SignInCredential[] {
  const { features } = deps.config
  const counted: SignInCredential[] = []
  if (features.password) counted.push('password')
  if (features.passkeys) counted.push('passkey')
  return counted
}

/**
 * Remove one of a user's passkeys, keeping a way to sign in unless `allowLast` says otherwise.
 *
 * The guard is skipped (a plain delete) when it cannot matter: with email links on (every account
 * keeps that way in), with passkeys off (the passkey was no way in), or when an operator
 * explicitly allows removing the last way in. Otherwise the store checks and deletes atomically.
 *
 * @example
 * ```ts
 * const outcome = await removePasskey(deps, user.id, passkeyId, { allowLast: false })
 * if (outcome === 'last-sign-in-method') throw new AuthError('last_sign_in_method')
 * ```
 */
export async function removePasskey(
  deps: AuthDeps,
  userId: string,
  passkeyId: string,
  options: { readonly allowLast: boolean },
): Promise<PasskeyRemoval> {
  const { features } = deps.config
  if (options.allowLast || features.emailLink || !features.passkeys)
    return (await deps.store.deletePasskey(userId, passkeyId)) ? 'ok' : 'not-found'
  return deps.store.deletePasskeyKeepingSignIn(userId, passkeyId, countedWaysIn(deps))
}
