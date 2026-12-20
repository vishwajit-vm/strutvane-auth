/**
 * `createPermissionProvider`: turns a set of policies into the contracts `PermissionProvider`.
 *
 * Register the result under core's `PermissionProviderToken`; the framework only ever talks to
 * that interface, which is why `framework` and `auth` never import each other.
 *
 * Permissions are `"<resource>.<action>"` strings (`"invoice.approve"`). Anything that does not
 * resolve to a known policy and action is denied (deny by default): unknown resources, malformed
 * permission strings, and a resource type that does not match the permission's prefix.
 *
 * With a role map (`options.roles`, the `roles` block of `config/auth.ts`), the grants of the
 * actor's roles join each policy as extra allow rules: `(policy allows OR role grants) AND NOT
 * policy denies` (see `compileRoleMap` for the full semantics). A resource WITHOUT a policy is then
 * decided by the role map alone; its schema (needed for `own` grants and the in-tenant wildcard
 * bound) comes from `options.schemas`, else from the framework's resource catalog
 * (`options.catalog`, framework 0.5.6+; see catalog.ts), and is otherwise unknown, so those fail
 * closed.
 *
 * A personal access token's actor (`attrs.tokenAbilities`, see token-abilities.ts) is held to its
 * abilities as a CEILING on top of everything above: an action is allowed only when the rules
 * allow it AND one of those patterns covers it (`*`, `invoice.*`, `invoice.view`). An empty list
 * allows nothing. Other actors (browser sessions) are decided by the rules alone.
 *
 * @module
 */
import type {
  Actor,
  Decision,
  Permission,
  PermissionProvider,
  QueryFilter,
  ResourceRef,
} from '@strutvane/framework/contracts'
import { abilityGranted } from '../engine/services/tokens.ts'
import { PolicyDefinitionError } from '../errors.ts'
import { tokenAbilitiesOf } from '../token-abilities.ts'
import { ActorAttributeError } from './bind.ts'
import { remember } from './bounded.ts'
import { catalogSchemas, type ResourceCatalogLike, recordForSchema } from './catalog.ts'
import { FALSE } from './filter.ts'
import { definePolicy, type Explanation, type ExtraGrant, type Policy } from './policy.ts'
import { compileRoleMap, type RoleLayer, type RoleMapConfig } from './roles.ts'
import { defineSchema, type ModelSchema } from './schema.ts'

/** The provider, plus helpers for tooling (`sv auth:explain`, `sv auth:matrix`). */
export interface StrutvanePermissionProvider extends PermissionProvider {
  /** The policy for a resource type, if any. */
  policy(resourceType: string): Policy | undefined
  /** Every registered policy. */
  readonly policies: readonly Policy[]
  /** The decision plus a per-rule trace. Unknown resources explain as `default-deny:no-policy`. */
  explain(actor: Actor | null, action: Permission, resource?: ResourceRef): Explanation
  /** The compiled role map (empty when none was configured). */
  readonly roles: RoleLayer
  /**
   * The fields `actor` may filter, sort and search `resourceType` on: exactly the fields the
   * policy lets them read (`Policy.filterableFields`), so a hidden field cannot be inferred one
   * comparison at a time. A resource without a policy is decided by the role map alone: an actor
   * whose roles may view it (`viewAny` or `view`) gets every field of its `options.schemas` entry,
   * else of its `options.resourceFields` entry (no field rules); anyone else, and every unknown
   * resource, gets an empty set (fail closed).
   */
  filterableFields(actor: Actor | null, resourceType: string): Promise<ReadonlySet<string>>
}

/** Options for {@link createPermissionProvider}. */
export interface PermissionProviderOptions {
  /** The role map from `config/auth.ts` (or an already compiled one). Default: no roles. */
  readonly roles?: RoleMapConfig | RoleLayer
  /**
   * Model schemas for resources that have no policy, so the role map can apply `own` grants and
   * the in-tenant wildcard bound to them. Resources with a policy use the policy's schema.
   */
  readonly schemas?: Readonly<Record<string, ModelSchema>>
  /**
   * The readable field names of resources that have neither a policy nor a schema here: in an app,
   * the non-hidden fields of `.strutvane/resources.json` (see `resource-fields.ts`). Only
   * {@link StrutvanePermissionProvider.filterableFields} reads them, for an actor whose roles may
   * view the resource; they grant nothing by themselves.
   */
  readonly resourceFields?: Readonly<Record<string, readonly string[]>>
  /**
   * The framework's resource catalog (`ResourceCatalogToken`, framework 0.5.6+), read lazily on
   * every check of a resource that has neither a policy nor a `schemas` entry: its tenant column,
   * owner column and comparable columns become that resource's schema (see catalog.ts for the
   * checks). Return `undefined` when there is none (an older framework): the resource is then
   * unknown, as without this option. A policy's schema and `schemas` always win over it.
   *
   * @example
   * catalog: () => (app.container.has(ResourceCatalogToken) ? app.make(ResourceCatalogToken) : undefined)
   */
  readonly catalog?: () => ResourceCatalogLike | undefined
}

const isLayer = (v: RoleMapConfig | RoleLayer): v is RoleLayer =>
  typeof (v as Partial<RoleLayer>).grantsFor === 'function'

/** A schema that compiles nothing: role-only resources without a known schema. */
const UNKNOWN_SCHEMA: ModelSchema = Object.freeze({
  table: 'strutvane_unknown',
  columns: Object.freeze({}),
})

const PERMISSION = /^([a-z][a-zA-Z0-9_-]{0,63})\.([a-zA-Z][a-zA-Z0-9_-]{0,63})$/

const deny = (reason: string): Decision => Object.freeze({ allowed: false, reason })

/** Build a deny-by-default `PermissionProvider` from policies (one per resource type). */
export function createPermissionProvider(
  policies: readonly Policy[],
  options: PermissionProviderOptions = {},
): StrutvanePermissionProvider {
  const byResource = new Map<string, Policy>()
  for (const p of policies) {
    if (byResource.has(p.resource))
      throw new PolicyDefinitionError(`Two policies for resource "${p.resource}"`)
    byResource.set(p.resource, p)
  }
  const layer =
    options.roles && isLayer(options.roles) ? options.roles : compileRoleMap(options.roles)
  const schemas = new Map<string, ModelSchema>()
  for (const [resource, schema] of Object.entries(options.schemas ?? {}))
    schemas.set(resource, defineSchema(schema))
  // A role-only resource's schema from the catalog: lazy (the schema is known only after boot),
  // cached per description. Without a catalog, never anything (today's fail-closed behaviour).
  const catalogSchema =
    options.catalog === undefined ? () => undefined : catalogSchemas(options.catalog)
  const resourceFields = new Map<string, readonly string[]>()
  for (const [resource, fields] of Object.entries(options.resourceFields ?? {}))
    resourceFields.set(resource, Object.freeze([...fields]))

  /**
   * An empty policy for a resource that only the role map grants: the same combination engine
   * (bound, validated, explainable), with no rules of its own. Built once per resource type and
   * schema. Types are normally model names, but any well-formed name a caller asks about with a
   * wildcard grant lands here, so the cache is capped (`remember`, bounded.ts).
   */
  const roleOnly = new Map<string, Policy>()
  const roleOnlyPolicy = (type: string, schema: ModelSchema | undefined): Policy => {
    let policy = roleOnly.get(type)
    // A catalog schema changes when the app registers a new schema: rebuilt then, else reused.
    if (!policy || policy.schema !== (schema ?? UNKNOWN_SCHEMA)) {
      policy = definePolicy(type, { schema: schema ?? UNKNOWN_SCHEMA }, () => undefined)
      remember(roleOnly, type, policy)
    }
    return policy
  }

  /**
   * The schema the role map uses for a resource without a policy: an explicit `schemas` entry,
   * else the catalog's description (checked), else unknown. `fromCatalog` marks the second case,
   * whose records are read through {@link recordForSchema}.
   */
  const roleOnlySchema = (
    type: string,
  ): { schema: ModelSchema | undefined; fromCatalog: boolean } => {
    const explicit = schemas.get(type)
    if (explicit) return { schema: explicit, fromCatalog: false }
    const described = catalogSchema(type)
    return { schema: described, fromCatalog: described !== undefined }
  }

  /**
   * Split and check a permission string, and collect the actor's role grants for it. A reason
   * means "deny"; a resource without a policy and without grants keeps `default-deny:no-policy`.
   */
  const resolve = (
    actor: Actor | null,
    action: Permission,
    resourceType: string | undefined,
  ):
    | { policy: Policy; name: string; grants: readonly ExtraGrant[]; fromCatalog: boolean }
    | { reason: string } => {
    const match = typeof action === 'string' ? PERMISSION.exec(action) : null
    if (!match) return { reason: 'default-deny:invalid-permission' }
    const [, type = '', name = ''] = match
    if (resourceType !== undefined && resourceType !== type)
      return { reason: 'default-deny:resource-mismatch' }
    // A token's abilities bound what its rules may allow (Sanctum: policy AND tokenCan).
    const abilities = tokenAbilitiesOf(actor)
    if (abilities !== undefined && !abilityGranted(abilities, action))
      return { reason: 'default-deny:token-ability' }
    const policy = byResource.get(type)
    if (policy) {
      const grants = layer.grantsFor(actor, type, name, policy.schema)
      return { policy, name, grants, fromCatalog: false }
    }
    const { schema, fromCatalog } = roleOnlySchema(type)
    const grants = layer.grantsFor(actor, type, name, schema)
    if (grants.length === 0) return { reason: 'default-deny:no-policy' }
    return { policy: roleOnlyPolicy(type, schema), name, grants, fromCatalog }
  }

  const explain = (
    actor: Actor | null,
    action: Permission,
    resource?: ResourceRef,
  ): Explanation => {
    const r = resolve(actor, action, resource?.type)
    if ('reason' in r) {
      return {
        resource: resource?.type ?? '',
        action: String(action),
        decision: deny(r.reason),
        rules: [],
      }
    }
    // A catalog resource's record is read as its described column types: a value the engine
    // can't compare (an id past 32 bits, a string in an integer column) becomes unknown (null),
    // which a role grant never matches, instead of a server error.
    const record =
      r.fromCatalog && resource?.record !== undefined
        ? recordForSchema(r.policy.schema, resource.record)
        : resource?.record
    if (!r.fromCatalog) return r.policy.explain(actor, r.name, record, r.grants)
    try {
      return r.policy.explain(actor, r.name, record, r.grants)
    } catch (error) {
      // An actor id the described owner column can't hold (a non-UUID id on a uuid column): the
      // `own` grant can't match it. A refusal, not a server error (the column came from the
      // catalog, not from the app's own policy code, where this error points at a real bug).
      if (!(error instanceof ActorAttributeError)) throw error
      return {
        resource: r.policy.resource,
        action: r.name,
        decision: deny('default-deny:actor-id-type'),
        rules: [],
      }
    }
  }

  return Object.freeze({
    policies: Object.freeze([...byResource.values()]),
    policy: (type: string) => byResource.get(type),
    roles: layer,
    explain,
    async can(actor: Actor | null, action: Permission, resource?: ResourceRef): Promise<Decision> {
      return explain(actor, action, resource).decision
    },
    async filterableFields(
      actor: Actor | null,
      resourceType: string,
    ): Promise<ReadonlySet<string>> {
      if (typeof resourceType !== 'string') return Object.freeze(new Set<string>())
      const policy = byResource.get(resourceType)
      if (policy) return Object.freeze(new Set(policy.filterableFields(actor)))
      // Role-only: readable only for an actor whose roles grant viewing the resource (token
      // abilities included; a row-conditional grant such as `own` counts, its rows are filtered
      // by `filterFor`), so no one learns values through filters on a resource they can't list.
      const views = ['viewAny', 'view'].some(
        (name) => !('reason' in resolve(actor, `${resourceType}.${name}`, resourceType)),
      )
      if (!views) return Object.freeze(new Set<string>())
      // Unchanged by the catalog: its aliases are not API fields (the framework maps them), and
      // the readable fields of a generated resource come from resources.json.
      const explicit = schemas.get(resourceType)
      const fields = explicit
        ? roleOnlyPolicy(resourceType, explicit).filterableFields(actor)
        : (resourceFields.get(resourceType) ?? [])
      return Object.freeze(new Set(fields))
    },
    async filterFor(
      actor: Actor | null,
      action: Permission,
      resourceType: string,
    ): Promise<QueryFilter> {
      const r = resolve(actor, action, resourceType)
      if ('reason' in r) return FALSE
      if (!r.fromCatalog) return r.policy.filterFor(actor, r.name, r.grants)
      try {
        return r.policy.filterFor(actor, r.name, r.grants)
      } catch (error) {
        // As in `explain`: an actor id the catalog's owner column can't hold lists nothing.
        if (!(error instanceof ActorAttributeError)) throw error
        return FALSE
      }
    },
  })
}
