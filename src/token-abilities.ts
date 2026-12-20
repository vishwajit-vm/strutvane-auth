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

/**
 * The `Actor.attrs` key that holds the team a token request asks to act in (B-19): the
 * `X-Tenant-Id` header when it is a team id, else the team the token is bound to. Set by the
 * native engine on every token actor that asks for a team. When the actor does NOT hold that team
 * (`actor.tenantId` unset: the token is unbound, bound to another team, or its user left the team),
 * {@link tokenTeamOf} still names it, so tenant resolution resolves it and the request is refused
 * (403) instead of silently running outside any team.
 */
export const TOKEN_TEAM_ATTR = 'tokenTeam'

/**
 * The team a token actor asked for, or `undefined` (not a token actor, or it asked for none).
 *
 * @example
 * tokenTeamOf(actor) // '0193…' for `X-Tenant-Id: 0193…`
 */
export function tokenTeamOf(actor: Actor | null): string | undefined {
  // Only token actors count: the native engine sets both keys on them, and strips both from what
  // an app's `actorAttributes` returns (see {@link withoutTokenAttributes}).
  if (
    actor === null ||
    actor.type !== 'user' ||
    !Object.hasOwn(actor.attrs, TOKEN_ABILITIES_ATTR) ||
    !Object.hasOwn(actor.attrs, TOKEN_TEAM_ATTR)
  )
    return undefined
  const value: unknown = actor.attrs[TOKEN_TEAM_ATTR]
  return typeof value === 'string' && value !== '' ? value : undefined
}

/**
 * An app's extra actor attributes without the keys only the engine may set on a token actor
 * (`tokenAbilities`, `tokenTeam`): an app's `actorAttributes` can never make a session look like a
 * token, or point a token at a team.
 *
 * @example
 * withoutTokenAttributes({ plan: 'pro', tokenTeam: 'x' }) // { plan: 'pro' }
 */
export function withoutTokenAttributes(
  attrs: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  // Object.fromEntries defines own properties, so a `__proto__` key stays a plain key (no setter).
  return Object.fromEntries(
    Object.entries(attrs).filter(
      ([key]) => key !== TOKEN_ABILITIES_ATTR && key !== TOKEN_TEAM_ATTR,
    ),
  )
}
