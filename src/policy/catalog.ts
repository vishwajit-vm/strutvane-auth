/**
 * The framework's resource catalog, as the role map reads it (framework 0.5.6+, RFC-0027 §3.1,
 * acceptance B-02).
 *
 * Why: a generated CRUD resource without a policy is decided by the role map alone. Two of the
 * role map's rules need the resource's schema: a resource wildcard inside a tenant reaches only
 * resources with a `tenantId` column, and `{ own: true }` compares an `ownerId` column with the
 * actor's id. Without a schema both fail closed, so in a teams app a new resource served nobody.
 * The framework knows each resource's table, tenant column and owner column from the migrations
 * and hands them over through the container (`ResourceCatalogToken` in `/core`). This module turns
 * one description into the {@link ModelSchema} the policy engine already understands.
 *
 * **Precedence:** a policy's own schema, then an explicit `schemas` entry of
 * `createPermissionProvider`, then the catalog. The catalog only ever fills a gap.
 *
 * **Fail closed (normative):** the description is checked, never trusted blindly, because the
 * token is a container binding any provider may replace:
 * - a description of another type than the one asked for, an internal type or table (identity,
 *   tenancy, audit and framework bookkeeping: `users`, `teams`, `team_*`, `auth_sessions`, …; see
 *   internal-resources.ts), an unsafe table name, or two columns with one name: no schema at all;
 * - a column whose name is not a plain lower-case identifier, or whose type is unknown: left out;
 * - `tenantColumn` must be a listed `text` or `uuid` column (tenant ids are strings), else the
 *   resource counts as platform-wide (no tenant wildcard reaches it inside a tenant);
 * - `ownerColumn` must be a listed `text`, `uuid` or `integer` column, else `{ own: true }` never
 *   matches;
 * - `global` counts only as an own `true` on a description without a tenant column (a shared
 *   table, #51); anything else leaves the table platform-wide. See {@link isSharedSchema}.
 * - `integer` maps to auth's 32-bit `int4`. The catalog's integers also cover 64-bit columns: an id
 *   past 2^31-1 (actor or row) never matches an `own` grant, and such a row value is compared as
 *   unknown (`null`), never truncated or rounded. That narrows, never widens.
 *
 * What auth can NOT check: that a listed column really exists in the table. The catalog is the
 * framework's description of the registered schema; a provider that rebinds the token is app code
 * with the same trust as one that binds `PermissionProviderToken` itself. The checks above make
 * sure a description can't contradict itself, nor point the role map at an identity table.
 *
 * The types are the framework's contract (`@strutvane/framework/contracts`, 0.5.6+). The checks
 * below still read every description as untrusted data, whatever its static type says.
 *
 * @module
 */
import type { ResourceCatalog, ResourceColumnType } from '@strutvane/framework/contracts'
import { remember } from './bounded.ts'
import { isInternalTable, isInternalType } from './internal-resources.ts'
import { type ColumnDef, type ColumnType, fitsType, type ModelSchema } from './schema.ts'

/** The reserved field names (RFC-0027 §3.1): the framework maps them to the real columns. */
export const TENANT_FIELD = 'tenantId'
export const OWNER_FIELD = 'ownerId'

/** The identifier rule of `schema.ts` (`quoteIdent`): lower case, at most 63 characters. */
const IDENT = /^[a-z_][a-z0-9_]{0,62}$/

/** More columns than any real table has: a description past this is refused, not scanned. */
const MAX_COLUMNS = 1600

const TYPES: Readonly<Record<ResourceColumnType, ColumnType>> = Object.freeze({
  text: 'text',
  uuid: 'uuid',
  integer: 'int4',
  float: 'float8',
  boolean: 'bool',
})

/** Schemas built from a description the catalog marks `global: true` (see {@link isSharedSchema}). */
const SHARED = new WeakSet<ModelSchema>()

const TENANT_TYPES: ReadonlySet<ColumnType> = new Set(['text', 'uuid'])
const OWNER_TYPES: ReadonlySet<ColumnType> = new Set(['text', 'uuid', 'int4'])

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** A catalog column type as auth's, or `undefined` for anything else. */
function columnType(value: unknown): ColumnType | undefined {
  return typeof value === 'string' && Object.hasOwn(TYPES, value)
    ? TYPES[value as ResourceColumnType]
    : undefined
}

/** Read a property without running a getter twice or trusting the prototype chain. */
function own(value: Readonly<Record<string, unknown>>, key: string): unknown {
  return Object.hasOwn(value, key) ? value[key] : undefined
}

/**
 * The model schema the role map uses for `type`, built from the catalog's description, or
 * `undefined` when the description is missing or can't be trusted (see the module docs). Never
 * throws: a bad description is the same as none (fail closed).
 *
 * Fields: every usable column under its own name, plus `tenantId` and `ownerId` for the tenant
 * and owner columns when they pass the checks.
 *
 * @example
 * schemaFromDescription('project', {
 *   type: 'project', table: 'projects', tenantColumn: 'tenant_id', ownerColumn: 'owner_id',
 *   columns: [{ name: 'tenant_id', type: 'uuid' }, { name: 'owner_id', type: 'integer' }],
 * })
 * // { table: 'projects', columns: { tenant_id: …, owner_id: …, tenantId: { column: 'tenant_id', type: 'uuid' }, ownerId: { column: 'owner_id', type: 'int4' } } }
 */
export function schemaFromDescription(type: string, description: unknown): ModelSchema | undefined {
  if (!isRecord(description)) return undefined
  const table = own(description, 'table')
  if (own(description, 'type') !== type || isInternalType(type)) return undefined
  if (typeof table !== 'string' || !IDENT.test(table) || isInternalTable(table)) return undefined
  const listed = own(description, 'columns')
  if (!Array.isArray(listed) || listed.length > MAX_COLUMNS) return undefined
  const columns: Record<string, ColumnDef> = Object.create(null) as Record<string, ColumnDef>
  const seen = new Set<string>()
  for (const entry of listed as readonly unknown[]) {
    if (!isRecord(entry)) continue
    const name = own(entry, 'name')
    if (typeof name !== 'string') continue
    // One name listed twice (perhaps with two types) is a description that contradicts itself.
    if (seen.has(name)) return undefined
    seen.add(name)
    const mapped = columnType(own(entry, 'type'))
    if (mapped === undefined || !IDENT.test(name)) continue
    columns[name] = Object.freeze({ column: name, type: mapped })
  }
  const alias = (key: string, allowed: ReadonlySet<ColumnType>): ColumnDef | undefined => {
    const name = own(description, key)
    if (typeof name !== 'string' || !Object.hasOwn(columns, name)) return undefined
    const column = columns[name]
    return column !== undefined && allowed.has(column.type) ? column : undefined
  }
  const tenant = alias('tenantColumn', TENANT_TYPES)
  const owner = alias('ownerColumn', OWNER_TYPES)
  if (tenant !== undefined) columns[TENANT_FIELD] = tenant
  if (owner !== undefined) columns[OWNER_FIELD] = owner
  const schema: ModelSchema = Object.freeze({ table, columns: Object.freeze({ ...columns }) })
  // The explicit mark only, as an own `true`: a table without a tenant column that is not marked
  // (a legacy table) stays platform-wide. A tenant column wins over the mark.
  if (tenant === undefined && own(description, 'global') === true) SHARED.add(schema)
  return schema
}

/**
 * Whether `schema` describes a table every tenant shares: the catalog marked it `global: true`
 * (created with `{ global: true }`, RFC-0027 §A3.2: "every team may see all of it") and it has no
 * tenant column. Only schemas built by {@link schemaFromDescription} can be shared; a policy's own
 * schema or a `schemas` entry never is.
 *
 * Why: inside a tenant, resource wildcards reach only tenant data, so a team role could never read
 * shared reference tables (categories, tags) and records that reference them couldn't be created
 * (strutvane-auth#51). The role map lets a tenant role's read wildcards (`viewAny`, `view`) reach a
 * shared table, and nothing more (see roles.ts).
 *
 * @example
 * isSharedSchema(schemaFromDescription('category', { type: 'category', table: 'categories', global: true, columns: [] })) // true
 */
export function isSharedSchema(schema: ModelSchema | undefined): boolean {
  return schema !== undefined && SHARED.has(schema)
}

/**
 * A record as the role map may compare it: exactly the schema's fields, each value as the column
 * type holds it, or `null` when it isn't one (a string for an integer column, an integer past
 * 32 bits, a non-UUID text for a uuid column, a missing value). Grants on a catalog resource are
 * allow rules only (`ownerId = actor.id` at most), so an unknown value can only make one match
 * less. A `bigint` in range is read as the number it is.
 *
 * Without this, a value the engine can't compare would stop the check with a server error instead
 * of a refusal.
 *
 * @example
 * recordForSchema(schema, { owner_id: 3_000_000_000, ownerId: 3_000_000_000 }) // { …, owner_id: null, ownerId: null }
 */
export function recordForSchema(
  schema: ModelSchema,
  record: unknown,
): Readonly<Record<string, unknown>> {
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>
  for (const [field, column] of Object.entries(schema.columns)) {
    const value = fitted(
      isRecord(record) ? fieldValue(record, field, column.column) : undefined,
      column,
    )
    out[field] = value
  }
  return Object.freeze(out)
}

/**
 * The raw value of a field. An alias (`ownerId`) falls back to its column (`owner_id`) when the
 * record has only the column; when it has both and they disagree, the value is unknown.
 */
function fieldValue(
  record: Readonly<Record<string, unknown>>,
  field: string,
  column: string,
): unknown {
  const value = own(record, field)
  if (field === column) return value
  const stored = own(record, column)
  if (value === undefined) return stored
  return stored === undefined || stored === value ? value : undefined
}

/** `value` as `column` holds it, or `null` (unknown) when it doesn't fit. */
function fitted(value: unknown, column: ColumnDef): unknown {
  const read = typeof value === 'bigint' && column.type === 'int4' ? bigintValue(value) : value
  return read !== null && read !== undefined && fitsType(read, column.type) ? read : null
}

/** A bigint as a safe number, or `undefined` past 2^53 (then `fitsType` refuses it anyway). */
function bigintValue(value: bigint): number | undefined {
  const number = Number(value)
  return Number.isSafeInteger(number) ? number : undefined
}

/** One cached answer of {@link catalogSchemas}. */
interface Cached {
  readonly description: unknown
  readonly key: string
  readonly schema: ModelSchema
}

/**
 * What {@link catalogSchemas} returns: the lookup, plus how many resource types it holds right
 * now (bounded by `MAX_CACHED_TYPES`; for tests and diagnostics).
 */
export type CatalogSchemaLookup = ((type: string) => ModelSchema | undefined) & {
  readonly size: number
}

/**
 * Lazy, cached schemas from a catalog. `catalog` is called on every lookup (the framework binds the
 * catalog lazily and its answers change when a new schema is registered, as in tests or `migrate`
 * in one process); a description is turned into a schema once and reused for as long as the
 * catalog answers with the same object or an identical one. A catalog that throws, or is not one,
 * answers `undefined` (fail closed).
 *
 * @example
 * const schemaOf = catalogSchemas(() => app.make(ResourceCatalogToken))
 * schemaOf('project')?.columns.tenantId // { column: 'tenant_id', type: 'uuid' }
 */
export function catalogSchemas(catalog: () => ResourceCatalog | undefined): CatalogSchemaLookup {
  const cache = new Map<string, Cached>()
  const lookup = (type: string): ModelSchema | undefined => {
    let description: unknown
    try {
      const current: unknown = catalog()
      if (!isRecord(current) || typeof current['describe'] !== 'function') {
        cache.delete(type)
        return undefined
      }
      description = (current as unknown as ResourceCatalog).describe(type)
    } catch {
      cache.delete(type)
      return undefined
    }
    const cached = cache.get(type)
    if (cached !== undefined && cached.description === description) return cached.schema
    const schema = schemaFromDescription(type, description)
    // Nothing usable (an unknown type, or a description refused above) is never cached, so asking
    // about names the catalog doesn't describe can't grow the cache, and a type the catalog no
    // longer describes is dropped.
    if (schema === undefined) {
      cache.delete(type)
      return undefined
    }
    // Keyed by content as well, so a catalog that builds a fresh object per call keeps one schema
    // (and one compiled role-only policy) for as long as the content is unchanged.
    // The shared mark is part of the key: a table marked global later gets a new schema.
    const key = `${isSharedSchema(schema) ? 'global:' : ''}${JSON.stringify(schema)}`
    if (cached !== undefined && cached.key === key) {
      remember(cache, type, { ...cached, description })
      return cached.schema
    }
    remember(cache, type, { description, key, schema })
    return schema
  }
  return Object.defineProperty(lookup, 'size', { get: () => cache.size }) as CatalogSchemaLookup
}
