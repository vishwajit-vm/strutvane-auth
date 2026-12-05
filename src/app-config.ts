/**
 * How the app provider finds the app's `config/auth.ts` and `config/tenancy.ts` settings, and the
 * boot check that makes a forgotten registration loud.
 *
 * Why this exists (2026-12-02): auth reads its settings from the app's config tree
 * (`app.settings.auth`), which holds only the files `config/index.ts` lists. A generated app that
 * did not list `config/auth.ts` booted with the defaults: the features, roles and limits chosen at
 * install time were silently off. A missing setting must never quietly mean "different security
 * than you wrote", so a `config/auth.ts` the app never loaded now stops the boot with the fix.
 *
 * Tenancy follows the framework's own rule (its `configureTenancy`): the config tree when the app
 * lists `tenancy`, else the plain-data `config/tenancy.ts`. Auth and the ORM then always agree on
 * whether teams are on, whichever way the app wires the file.
 *
 * @module
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { BootError } from '@strutvane/framework'

/** The code of the boot error raised when `config/auth.ts` exists but was never loaded. */
export const AUTH_CONFIG_NOT_LOADED = 'auth_config_not_loaded'

/**
 * The app's root folder: the framework application's `basePath` when it has one (the app the
 * framework boots), else the given fallback (`config/app.ts` `root`, else the working directory).
 *
 * @example
 * projectRoot(app, process.cwd()) // '/srv/blog'
 */
export function projectRoot(app: object, fallback: string): string {
  const basePath: unknown = 'basePath' in app ? app.basePath : undefined
  return typeof basePath === 'string' && basePath !== '' ? basePath : fallback
}

/**
 * Stop the boot when the app has a `config/auth.ts` but its config tree has no `auth` entry: the
 * file was never registered in `config/index.ts`, so every setting in it would be ignored.
 *
 * @example
 * assertAuthConfigLoaded(app.settings.auth, '/srv/blog') // throws BootError when unregistered
 */
export function assertAuthConfigLoaded(loaded: unknown, root: string): void {
  if (loaded !== undefined) return
  if (!existsSync(join(root, 'config', 'auth.ts'))) return
  throw new BootError(
    AUTH_CONFIG_NOT_LOADED,
    "@strutvane/auth: config/auth.ts exists, but the app never loaded it, so none of its sign-in features, roles or limits would apply (they would silently fall back to the package's defaults).",
    "Register it in config/index.ts: add `import authSettings from './auth.ts'` and put `auth: defineConfig(() => authSettings)` in the exported object (defineConfig comes from '@strutvane/framework').",
  )
}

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
