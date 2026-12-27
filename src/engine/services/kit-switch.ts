/**
 * What `node strut auth:kit` needs from the engine to switch kits safely (RFC-0030 §2.2):
 * counts of what a downgrade would affect, and revoking every personal access token when
 * `apiTokens` goes off.
 *
 * System operations (no request, no actor): only server-side code calls them, through
 * `@strutvane/auth/admin`. They work whatever the switches are, because the switches are exactly
 * what is being changed.
 *
 * Why tokens are revoked and nothing else is: a token is a bearer credential, not user data.
 * Left in place while `apiTokens` is off, it stops working, and comes back to life the moment
 * the switch goes on again, possibly years later and long after anyone remembers it. Two-factor
 * secrets and passkeys, by contrast, are kept: they make an account stronger when the feature
 * returns, and deleting them is the user's (or `auth:recover`'s) call, not a config change's.
 *
 * @module
 */
import { type AuthDeps, emit } from '../core/deps.ts'
import type { CredentialImpact, CredentialImpactInput } from '../ports/store.ts'

/** The kit-switch operations. */
export interface KitSwitchService {
  /**
   * Counts of what changing the switches from `before` to `after` would affect. `undefined`
   * when the store cannot count (a custom store without `credentialImpact`): the caller must
   * then refuse the downgrade.
   *
   * @example
   * const impact = await auth.kitSwitch.impact({ before, after })
   */
  impact(
    input: Pick<CredentialImpactInput, 'before' | 'after'>,
  ): Promise<CredentialImpact | undefined>
  /**
   * Revoke every personal access token, one by one, emitting `token.revoked` for each. Resolves
   * to the number revoked, or `undefined` when the store cannot list them (refuse then).
   *
   * @example
   * await auth.kitSwitch.revokeAllTokens() // 3
   */
  revokeAllTokens(): Promise<number | undefined>
}

/** Build the {@link KitSwitchService}. */
export function kitSwitchService(deps: AuthDeps): KitSwitchService {
  return {
    async impact(input) {
      if (!deps.store.credentialImpact) return undefined
      return deps.store.credentialImpact({ ...input, now: deps.clock.now() })
    },
    async revokeAllTokens() {
      if (!deps.store.listAllTokens) return undefined
      let revoked = 0
      for (const token of await deps.store.listAllTokens()) {
        // A token deleted meanwhile (by its owner) is simply not counted.
        if (!(await deps.store.deleteToken(token.userId, token.id))) continue
        revoked++
        await emit(deps, undefined, {
          type: 'token.revoked',
          userId: token.userId,
          tokenId: token.id,
        })
      }
      return revoked
    },
  }
}
