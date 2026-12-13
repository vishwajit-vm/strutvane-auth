/**
 * The readable fields of the app's generated resources, for `filterableFields` on resources that
 * have no auth policy (decided by the role map alone).
 *
 * Why: `node strut migrate` writes `.strutvane/resources.json`, the metadata of every resource the
 * framework serves (its table, and each field with a `hidden` flag). The framework reads the same
 * file for the CRUD API and the UI manifest. Without it, auth knew no field of a role-only
 * resource, so `filterableFields(admin, 'projects')` was empty although `can(admin,
 * 'projects.viewAny')` was allowed: admins saw no chart metrics and could not filter or sort
 * (acceptance 2026-12-13, charts N-08).
 *
 * Fail closed: a missing file, an unknown format version or a malformed entry contributes no
 * field (the earlier behaviour: an empty set), never a guessed one. Hidden fields, internal tables
 * and names that are not plain identifiers are left out. The file is read once, at boot.
 *
 * @module
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

/** The only `resources.json` format version this reader understands. */
const VERSION = 1
const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** What {@link readResourceFields} found. */
export interface ResourceFieldsResult {
  /** Table (the permission's resource type) → its readable field names. */
  readonly fields: Readonly<Record<string, readonly string[]>>
  /** Why nothing (or not everything) was read, for a boot warning; empty when all is well. */
  readonly problems: readonly string[]
}

/**
 * Read `<root>/.strutvane/resources.json`: per resource, the names of its fields that are not
 * hidden.
 *
 * @example
 * readResourceFields('/srv/app').fields['projects'] // ['id', 'name', 'status', 'created_at']
 */
export function readResourceFields(root: string): ResourceFieldsResult {
  const file = join(root, '.strutvane', 'resources.json')
  if (!existsSync(file)) return { fields: {}, problems: [] }
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return {
      fields: {},
      problems: ['.strutvane/resources.json is not valid JSON; run `node strut migrate`'],
    }
  }
  if (!isRecord(parsed) || parsed['version'] !== VERSION || !Array.isArray(parsed['resources']))
    return {
      fields: {},
      problems: [
        `.strutvane/resources.json is not format version ${VERSION}; update @strutvane/auth or run \`node strut migrate\``,
      ],
    }
  const out: Record<string, readonly string[]> = Object.create(null) as Record<
    string,
    readonly string[]
  >
  const problems: string[] = []
  for (const resource of parsed['resources']) {
    const table = isRecord(resource) ? resource['table'] : undefined
    if (!isRecord(resource) || typeof table !== 'string' || !NAME.test(table)) {
      problems.push('.strutvane/resources.json has a resource without a valid table name')
      continue
    }
    if (resource['internal'] === true || !Array.isArray(resource['fields'])) continue
    const names: string[] = []
    for (const field of resource['fields']) {
      if (!isRecord(field) || field['hidden'] !== false) continue
      const name = field['name']
      if (typeof name === 'string' && NAME.test(name)) names.push(name)
    }
    out[table] = Object.freeze(names)
  }
  return { fields: out, problems }
}
