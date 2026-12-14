/**
 * The app's tenancy settings, by the framework's own rule (its `configureTenancy`): the config
 * tree's `tenancy` entry when the app lists one, else the plain-data `config/tenancy.ts`. Auth and
 * the ORM then always agree on whether teams are on, whichever way the app wires the file.
 *
 * Its own module, with nothing but Node built-ins, because the CLI commands read it too (N-17):
 * `commands.ts` is loaded on every `node strut` run, and must not pull in the framework's runtime
 * just to decide whether `tenant:create` may run.
 *
 * @module
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

/**
 * The tenancy settings: the config tree's `tenancy` entry when the app lists one, else the
 * default export of `config/tenancy.ts` (the file the CLI and the framework's ORM read), else
 * `undefined` (single-tenant).
 *
 * @example
 * await tenancySettings(app.settings.tenancy, '/srv/blog') // { enabled: true, column: 'tenant_id' }
 */
export async function tenancySettings(loaded: unknown, root: string): Promise<unknown> {
  if (loaded !== undefined) return loaded
  const file = join(root, 'config', 'tenancy.ts')
  if (!existsSync(file)) return undefined
  const module = (await import(pathToFileURL(file).href)) as { readonly default?: unknown }
  return module.default
}

/**
 * Is tenancy on (`enabled` exactly `true`)? Anything else, including a missing file, is off:
 * the same test the app provider applies to its team routes.
 *
 * @example
 * tenancyOn({ enabled: true }) // true
 * tenancyOn(undefined)         // false
 */
export function tenancyOn(settings: unknown): boolean {
  return (
    typeof settings === 'object' &&
    settings !== null &&
    (settings as { readonly enabled?: unknown }).enabled === true
  )
}
