/**
 * How a personal access token's abilities travel with its actor.
 *
 * Why `attrs.tokenAbilities` and not the contracts' `Actor.permissions`: in auth's policy engine
 * `permissions` are pre-resolved GRANTS (an unconditional allow, `allow:actor-permission`), so a
 * token with `*` there would be allowed everything, policies and roles aside. Abilities are the
 * opposite: a CEILING on what the user's own rules allow (Sanctum's `policy AND tokenCan`). They
 * ride in `attrs` (JSON, frozen with the actor), set only by the native engine for bearer requests.
 *
 * @module
 */
import type { Actor } from '@strutvane/framework/contracts'

/** The `Actor.attrs` key that holds a token actor's effective abilities. */
export const TOKEN_ABILITIES_ATTR = 'tokenAbilities'

/**
 * The token abilities an actor is held to, or `undefined` for an actor that is not a token
 * (a browser session, a service): those are held to their rules alone. A malformed value (not a
 * list of strings) counts as NO abilities, so it can only refuse, never widen.
 *
 * @example
 * tokenAbilitiesOf(actor) // ['invoice.viewAny'] for a token limited to listing invoices
 */
export function tokenAbilitiesOf(actor: Actor | null): readonly string[] | undefined {
  if (actor === null || !Object.hasOwn(actor.attrs, TOKEN_ABILITIES_ATTR)) return undefined
  const value: unknown = actor.attrs[TOKEN_ABILITIES_ATTR]
  return Array.isArray(value) && value.every((a) => typeof a === 'string') ? value : []
}
