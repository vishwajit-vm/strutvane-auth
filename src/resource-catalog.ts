/**
 * The app's resource catalog for the role map (`ResourceCatalogToken` in
 * `@strutvane/framework/core`, framework 0.5.6+; RFC-0027 §3.2), used only when the app opts in.
 *
 * Read lazily: the framework describes resources from the schema registered at boot, after auth's
 * `register()`, and again whenever a new schema is registered. The framework's v1 runtime doesn't
 * bind the token; without a binding the role map behaves exactly as before: resources without a
 * policy have no known schema, and `own` grants and tenant wildcards on them fail closed.
 *
 * @module
 */
import type { ResourceCatalog } from '@strutvane/framework/contracts'
import { type Application, ResourceCatalogToken } from '@strutvane/framework/core'

/**
 * Whether the app opted in to the role map for generated resources: `generatedResources` is
 * exactly `'role-map'` in its auth settings (the `auth` config tree, which is where the framework
 * reads the setting too, and which `assertAuthConfigLoaded` guarantees holds `config/auth.ts`).
 *
 * Why auth checks it as well: the framework asks the role map about a policy-less generated
 * resource only with the opt-in, but `PermissionProvider.can()` is also called by hand-written
 * routes, screens and other packages. Wiring the catalog without the opt-in would open `own` and
 * tenant-wildcard grants on those resources for them although the app never chose it. Missing,
 * `'admin-only'`, a typo or anything unreadable: `false` (fail closed; the framework refuses an
 * invalid value at boot itself).
 *
 * @example
 * generatedResourcesOptIn({ generatedResources: 'role-map' }) // true
 * generatedResourcesOptIn({}) // false
 */
export function generatedResourcesOptIn(authConfig: unknown): boolean {
  if (typeof authConfig !== 'object' || authConfig === null) return false
  try {
    return Reflect.get(authConfig, 'generatedResources') === 'role-map'
  } catch {
    return false
  }
}

/** The two container methods the lookup uses. */
export type CatalogContainer = Pick<Application['container'], 'has' | 'make'>

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null

/**
 * A function returning the app's resource catalog, or `undefined` when none is bound. A container
 * that throws, or a binding that is not a catalog (any provider may rebind the token), also
 * answers `undefined` (fail closed).
 *
 * @example
 * createPermissionProvider(policies, { roles, catalog: appResourceCatalog(app.container) })
 */
export function appResourceCatalog(container: CatalogContainer): () => ResourceCatalog | undefined {
  return () => {
    try {
      if (!container.has(ResourceCatalogToken)) return undefined
      const catalog: unknown = container.make(ResourceCatalogToken)
      return isRecord(catalog) && typeof catalog['describe'] === 'function'
        ? (catalog as unknown as ResourceCatalog)
        : undefined
    } catch {
      return undefined
    }
  }
}
