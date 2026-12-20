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

/** Stores already warned about a missing `deletePasskeyKeepingSignIn` (one warning each). */
const warnedStores = new WeakSet<object>()

/**
 * Remove one of a user's passkeys, keeping a way to sign in unless `allowLast` says otherwise.
 *
 * Every removal goes through the store's ONE locked operation (`deletePasskeyKeepingSignIn`), so
 * an operator's removal and a user's removal of another passkey are serialised too. When the
 * guard cannot matter (email links on: every account keeps that way in; passkeys off: the passkey
 * was no way in) it runs with `allowLast` and reports a plain `'ok'`. Otherwise `allowLast` is the
 * operator's explicit choice, answered `'ok-last'` when the last way in went.
 *
 * A custom store without the method (written for 0.5.4) fails closed: a user's removal is
 * refused (`'last-sign-in-method'`), an operator's explicit `allowLast` removal still happens and
 * is reported as `'ok-last'` (it could not be checked), and the store is named in one warning.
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
  const applies = features.passkeys && !features.emailLink
  const allowLast = options.allowLast || !applies
  const outcome = await deps.store.deletePasskeyKeepingSignIn?.(
    userId,
    passkeyId,
    countedWaysIn(deps),
    { allowLast },
  )
  if (outcome !== undefined) return outcome === 'ok-last' && !applies ? 'ok' : outcome
  return removeWithoutGuard(deps, userId, passkeyId, { applies, allowLast })
}

/** The fail-closed fallback for a store without `deletePasskeyKeepingSignIn` (see above). */
async function removeWithoutGuard(
  deps: AuthDeps,
  userId: string,
  passkeyId: string,
  options: { readonly applies: boolean; readonly allowLast: boolean },
): Promise<PasskeyRemoval> {
  if (options.applies && !warnedStores.has(deps.store)) {
    warnedStores.add(deps.store)
    deps.logger?.warn(
      'auth: the AuthStore has no deletePasskeyKeepingSignIn, so passkey removals are refused (fail closed); implement it (see the store contract in @strutvane/auth)',
    )
  }
  // "Not yours" first, as with the store method: the answer never says whether it was the last.
  const owned = (await deps.store.listPasskeys(userId)).some((p) => p.id === passkeyId)
  if (!owned) return 'not-found'
  if (!options.allowLast) return 'last-sign-in-method'
  if (!(await deps.store.deletePasskey(userId, passkeyId))) return 'not-found'
  return options.applies ? 'ok-last' : 'ok'
}
