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

/**
 * Does the plain-data `config/tenancy.ts` source say `enabled: true` at the top level of its
 * default export? Read as TEXT, never run: `node strut list` asks every command whether it is
 * hidden synchronously, before any app config is loaded (B-08), and listing commands must not
 * execute app code. Comments and string contents are skipped and only the export's own keys
 * count, so `rls: { enabled: true }` or a comment saying `enabled: true` never turns it on.
 * Anything this cannot read (a computed value, a spread, no default export) counts as off.
 *
 * @example
 * tenancyEnabledInSource("export default {\n  enabled: true,\n  column: 'tenant_id',\n}") // true
 * tenancyEnabledInSource('export default { enabled: process.env.X === "1" }')         // false
 */
export function tenancyEnabledInSource(source: string): boolean {
  const code = stripCommentsAndStrings(source)
  const at = code.search(/\bexport\s+default\b/)
  if (at < 0) return false
  const open = code.indexOf('{', at)
  // Only an object literal right after `export default` (nothing computed in between).
  if (open < 0 || !/^\s*$/.test(code.slice(at, open).replace(/\bexport\s+default\b/, '')))
    return false
  let depth = 0
  let top = ''
  for (let i = open; i < code.length; i++) {
    const ch = code[i]
    if (ch === '{' || ch === '[' || ch === '(') depth++
    else if (ch === '}' || ch === ']' || ch === ')') {
      depth--
      if (depth === 0) break
    } else if (depth === 1) top += ch
  }
  if (depth !== 0) return false
  // Keys at the top level only; a spread could override anything, so it reads as off.
  if (top.includes('...')) return false
  const values = [...top.matchAll(/(?:^|[,\s])["'`]?enabled["'`]?\s*:\s*([^,\s]+)/g)].map(
    (m) => m[1],
  )
  return values.length > 0 && values.at(-1) === 'true'
}

/** Remove comments and blank out string contents (keeping the quotes), so neither can be read as code. */
function stripCommentsAndStrings(source: string): string {
  let out = ''
  for (let i = 0; i < source.length; i++) {
    const ch = source[i]
    const next = source[i + 1]
    if (ch === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') i++
      out += '\n'
    } else if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2)
      i = end < 0 ? source.length : end + 1
      out += ' '
    } else if (ch === '"' || ch === "'" || ch === '`') {
      let j = i + 1
      while (j < source.length && source[j] !== ch) j += source[j] === '\\' ? 2 : 1
      // A plain name keeps its text (a quoted key such as "enabled"); any other string is blanked.
      const text = source.slice(i + 1, j)
      out += /^[A-Za-z_$][\w$]*$/.test(text) ? `${ch}${text}${ch}` : `${ch}${ch}`
      i = j
    } else out += ch
  }
  return out
}
