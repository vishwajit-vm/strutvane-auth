/**
 * Finds the framework's resource catalog in an app's container, when the framework has one
 * (`ResourceCatalogToken` in `@strutvane/framework/core`, framework 0.5.6+; RFC-0027 §3.2).
 *
 * Why a lookup instead of a plain import: auth's peer range still accepts framework 0.5.0–0.5.5,
 * which have no such token. A named import of a missing export fails when the module loads, so the
 * token is read from the `/core` namespace at runtime. Without it (an older framework, or a v1
 * runtime that doesn't bind it) the lookup answers `undefined` and the role map behaves exactly as
 * before: resources without a policy have no known schema, and `own` grants and tenant wildcards
 * on them fail closed. Once the peer range requires `^0.5.6`, import the token directly.
 *
 * Used only when the app opts in ({@link generatedResourcesOptIn}).
 *
 * Read lazily: the framework describes resources from the schema registered at boot, after auth's
 * `register()`, and again whenever a new schema is registered.
 *
 * @module
 */
import type { ResourceCatalogLike } from './policy/catalog.ts'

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

/** The two container methods the lookup uses (the framework's `Resolver`). */
export interface CatalogContainer {
  has(token: never): boolean
  make(token: never): unknown
}

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null

/** A framework token: `{ id: symbol, name: string }` (core's `token()`). */
function isToken(value: unknown): boolean {
  return isRecord(value) && typeof value['id'] === 'symbol' && typeof value['name'] === 'string'
}

/**
 * A function returning the app's resource catalog, or `undefined` when the framework has none.
 * `core` is the `@strutvane/framework/core` namespace (a parameter, so tests can pass a fake one).
 * A container or catalog that throws, or binds something that is not a catalog, also answers
 * `undefined` (fail closed).
 *
 * @example
 * import * as core from '@strutvane/framework/core'
 * createPermissionProvider(policies, { roles, catalog: appResourceCatalog(app.container, core) })
 */
export function appResourceCatalog(
  container: CatalogContainer,
  core: object,
): () => ResourceCatalogLike | undefined {
  const token: unknown = Reflect.get(core, 'ResourceCatalogToken')
  if (!isToken(token)) return () => undefined
  const key = token as never
  return () => {
    try {
      if (!container.has(key)) return undefined
      const catalog = container.make(key)
      return isRecord(catalog) && typeof catalog['describe'] === 'function'
        ? (catalog as unknown as ResourceCatalogLike)
        : undefined
    } catch {
      return undefined
    }
  }
}
