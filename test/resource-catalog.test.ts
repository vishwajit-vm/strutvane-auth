// The framework's resource catalog (framework 0.5.6+, RFC-0027, acceptance B-02): a resource
// without a policy gets its tenant and owner columns from the catalog, so tenant wildcards and
// `{ own: true }` grants reach generated resources in teams apps. Every case where the catalog is
// missing, wrong or hostile must leave access exactly as narrow as before (fail closed).
import type { Actor, ResourceCatalog, ResourceDescription } from '@strutvane/framework/contracts'
import {
  createApp,
  createContainer,
  PermissionProviderToken,
  ResourceCatalogToken,
} from '@strutvane/framework/core'
import { describe, expect, it } from 'vitest'
import { MAX_CACHED_TYPES, remember } from '../src/policy/bounded.ts'
import { catalogSchemas, recordForSchema, schemaFromDescription } from '../src/policy/catalog.ts'
import {
  INTERNAL_TABLES,
  INTERNAL_TYPES,
  isInternalTable,
  isInternalType,
} from '../src/policy/internal-resources.ts'
import { definePolicy } from '../src/policy/policy.ts'
import { createPermissionProvider } from '../src/policy/provider.ts'
import { defineSchema } from '../src/policy/schema.ts'
import { createAuthProvider } from '../src/provider.ts'
import { appResourceCatalog, generatedResourcesOptIn } from '../src/resource-catalog.ts'

const TENANT = '0190f2a0-0000-7000-8000-0000000000a1'
const ALICE = '7'

/** A generated, team-owned resource, as the framework describes `projects`. */
const PROJECT: ResourceDescription = Object.freeze({
  type: 'project',
  table: 'projects',
  tenantColumn: 'tenant_id',
  ownerColumn: 'owner_id',
  columns: Object.freeze([
    { name: 'id', type: 'integer' },
    { name: 'tenant_id', type: 'uuid' },
    { name: 'owner_id', type: 'integer' },
    { name: 'title', type: 'text' },
  ]),
}) as ResourceDescription

/** A platform-wide generated resource (no tenant column). */
const SETTING: ResourceDescription = Object.freeze({
  type: 'setting',
  table: 'settings',
  columns: Object.freeze([
    { name: 'id', type: 'integer' },
    { name: 'key', type: 'text' },
  ]),
}) as ResourceDescription

const catalogOf =
  (...descriptions: ResourceDescription[]) =>
  (): ResourceCatalog => ({
    describe: (type) => descriptions.find((d) => d.type === type),
  })

const ROLES = {
  owner: { scope: 'tenant', permissions: ['*'] },
  member: {
    scope: 'tenant',
    permissions: ['*.viewAny', '*.view', { action: '*.update', own: true }],
  },
  editor: { permissions: [{ action: '*.update', own: true }] },
  viewer: { scope: 'any', permissions: ['*.view'] },
} as const

const actor = (roles: string[], extra: Partial<Actor> = {}): Actor => ({
  id: ALICE,
  type: 'user',
  roles,
  attrs: {},
  ...extra,
})
const inTeam = (roles: string[], extra: Partial<Actor> = {}) =>
  actor(roles, { tenantId: TENANT, ...extra })

const row = (owner: unknown, extra: Record<string, unknown> = {}) => ({
  id: 1,
  tenant_id: TENANT,
  owner_id: owner,
  title: 't',
  tenantId: TENANT,
  ownerId: owner,
  ...extra,
})

const providerWith = (catalog: () => ResourceCatalog | undefined) =>
  createPermissionProvider([], { roles: { roles: ROLES }, catalog })

describe('schemaFromDescription', () => {
  it('maps columns and the tenantId / ownerId aliases', () => {
    expect(schemaFromDescription('project', PROJECT)).toEqual({
      table: 'projects',
      columns: {
        id: { column: 'id', type: 'int4' },
        tenant_id: { column: 'tenant_id', type: 'uuid' },
        owner_id: { column: 'owner_id', type: 'int4' },
        title: { column: 'title', type: 'text' },
        tenantId: { column: 'tenant_id', type: 'uuid' },
        ownerId: { column: 'owner_id', type: 'int4' },
      },
    })
    const all = schemaFromDescription('thing', {
      type: 'thing',
      table: 'things',
      columns: [
        { name: 'price', type: 'float' },
        { name: 'active', type: 'boolean' },
      ],
    })
    expect(all?.columns).toEqual({
      price: { column: 'price', type: 'float8' },
      active: { column: 'active', type: 'bool' },
    })
  })

  it('refuses a description that is not for the type asked, or not a description', () => {
    expect(schemaFromDescription('invoice', PROJECT)).toBeUndefined()
    for (const bad of [undefined, null, 'projects', 42, [], { ...PROJECT, columns: 'id' }])
      expect(schemaFromDescription('project', bad)).toBeUndefined()
    expect(
      schemaFromDescription('project', {
        ...PROJECT,
        columns: Array.from({ length: 1601 }, (_, i) => ({ name: `c${i}`, type: 'text' })),
      }),
    ).toBeUndefined()
  })

  it('never describes an internal table, by name or by prefix', () => {
    const tables = [...INTERNAL_TABLES, 'team_projects', 'auth_anything', 'strutvane_locks']
    for (const table of tables)
      expect(schemaFromDescription('project', { ...PROJECT, table }), table).toBeUndefined()
    // Sanity: the list covers the framework's identity tables and the legacy adapter's.
    for (const table of [
      'sessions',
      'password_reset_tokens',
      'roles',
      'permissions',
      'role_permissions',
      'audit_events',
      'user',
      'session',
      'account',
      'verification',
      'member',
      'organization',
      'invitation',
      'strutvane_rate_limits',
    ])
      expect(isInternalTable(table), table).toBe(true)
  })

  it('never describes an internal resource type, whatever table it names', () => {
    const types = [
      ...INTERNAL_TYPES,
      'teamMember',
      'teamInvitation',
      'authSession',
      'strutvaneRateLimit',
    ]
    for (const type of types)
      expect(
        schemaFromDescription(type, { ...PROJECT, type, table: 'projects' }),
        type,
      ).toBeUndefined()
    for (const type of ['user', 'session', 'personalAccessToken', 'apiToken', 'role', 'permission'])
      expect(isInternalType(type), type).toBe(true)
  })

  it('still describes business resources whose names resemble internal ones', () => {
    const pairs: readonly (readonly [string, string])[] = [
      ['account', 'accounts'],
      ['member', 'members'],
      ['organization', 'organizations'],
      ['invitation', 'invitations'],
      ['author', 'authors'],
      ['teammate', 'teammates'],
      ['userProfile', 'user_profiles'],
    ]
    for (const [type, table] of pairs)
      expect(schemaFromDescription(type, { ...PROJECT, type, table }), type).toBeDefined()
  })

  it('never describes an unsafe table name', () => {
    for (const table of ['Projects', 'app.projects', 'projects"; drop table users;--', '', 7])
      expect(schemaFromDescription('project', { ...PROJECT, table })).toBeUndefined()
  })

  it('refuses a description that lists one column twice', () => {
    expect(
      schemaFromDescription('project', {
        ...PROJECT,
        columns: [...PROJECT.columns, { name: 'owner_id', type: 'text' }],
      }),
    ).toBeUndefined()
  })

  it('drops columns with unsafe names or unknown types, and aliases that point at them', () => {
    const schema = schemaFromDescription('project', {
      ...PROJECT,
      columns: [
        { name: 'tenant_id', type: 'date' },
        { name: 'owner_id', type: 'decimal' },
        { name: 'Title', type: 'text' },
        { name: 'ownerId', type: 'integer' },
        { name: 7, type: 'text' },
        'id',
        { name: 'ok', type: 'text' },
      ],
    })
    expect(schema?.columns).toEqual({ ok: { column: 'ok', type: 'text' } })
  })

  it('keeps tenantColumn only for a listed text or uuid column', () => {
    const tenantOf = (description: unknown) =>
      schemaFromDescription('project', description)?.columns['tenantId']
    expect(tenantOf({ ...PROJECT, tenantColumn: 'missing' })).toBeUndefined()
    expect(tenantOf({ ...PROJECT, tenantColumn: 'id' })).toBeUndefined() // integer
    expect(tenantOf({ ...PROJECT, tenantColumn: 42 })).toBeUndefined()
    expect(tenantOf({ ...PROJECT, tenantColumn: 'title' })).toEqual({
      column: 'title',
      type: 'text',
    })
  })

  it('keeps ownerColumn only for a listed text, uuid or integer column', () => {
    const ownerOf = (description: unknown) =>
      schemaFromDescription('project', description)?.columns['ownerId']
    expect(ownerOf({ ...PROJECT, ownerColumn: 'missing' })).toBeUndefined()
    expect(
      ownerOf({
        ...PROJECT,
        ownerColumn: 'flag',
        columns: [...PROJECT.columns, { name: 'flag', type: 'boolean' }],
      }),
    ).toBeUndefined()
    expect(
      ownerOf({
        ...PROJECT,
        ownerColumn: 'score',
        columns: [...PROJECT.columns, { name: 'score', type: 'float' }],
      }),
    ).toBeUndefined()
    expect(ownerOf({ ...PROJECT, ownerColumn: 'tenant_id' })).toEqual({
      column: 'tenant_id',
      type: 'uuid',
    })
  })
})

describe('recordForSchema', () => {
  const schema = schemaFromDescription('project', PROJECT)
  if (schema === undefined) throw new Error('fixture')

  it('keeps values of the right type and turns everything else into null', () => {
    expect(recordForSchema(schema, row(7))).toEqual(row(7))
    expect(recordForSchema(schema, row(7n))).toMatchObject({ owner_id: 7, ownerId: 7 })
    for (const owner of ['7', 3_000_000_000, 2n ** 40n, 2n ** 60n, 7.5, true, null, undefined])
      expect(recordForSchema(schema, row(owner)), String(owner)).toMatchObject({
        owner_id: null,
        ownerId: null,
      })
    expect(
      recordForSchema(schema, row(7, { tenant_id: 'not-a-uuid', tenantId: 'x' })),
    ).toMatchObject({ tenant_id: null, tenantId: null })
    expect(recordForSchema(schema, null)).toMatchObject({ id: null, ownerId: null })
  })

  it('reads an alias from its column, and treats a disagreeing alias as unknown', () => {
    expect(recordForSchema(schema, { owner_id: 7 })).toMatchObject({ ownerId: 7 })
    expect(recordForSchema(schema, { ownerId: 7 })).toMatchObject({ ownerId: 7, owner_id: null })
    expect(recordForSchema(schema, { owner_id: 8, ownerId: 7 })).toMatchObject({ ownerId: null })
  })

  it('leaves out every key the schema does not name', () => {
    const out = recordForSchema(schema, { ...row(7), password: 'x', __proto__: { ownerId: 7 } })
    expect(Object.keys(out).sort()).toEqual(Object.keys(schema.columns).sort())
    expect(Object.isFrozen(out)).toBe(true)
  })
})

describe('remember', () => {
  it('keeps the newest entries up to the cap, oldest dropped first', () => {
    const map = new Map<string, number>()
    for (const [i, key] of ['a', 'b', 'c', 'd'].entries()) remember(map, key, i, 3)
    expect([...map.keys()]).toEqual(['b', 'c', 'd'])
    remember(map, 'b', 9, 3) // storing again makes it the newest
    remember(map, 'e', 4, 3)
    expect([...map.entries()]).toEqual([
      ['d', 3],
      ['b', 9],
      ['e', 4],
    ])
  })
})

describe('catalogSchemas', () => {
  it('builds a schema once per description, and again when the description changes', () => {
    let current: ResourceDescription = PROJECT
    let calls = 0
    const schemaOf = catalogSchemas(() => ({
      describe: (type) => {
        calls++
        return type === 'project' ? current : undefined
      },
    }))
    const first = schemaOf('project')
    expect(schemaOf('project')).toBe(first)
    // A fresh but identical object keeps the same schema.
    current = { ...PROJECT, columns: [...PROJECT.columns] }
    expect(schemaOf('project')).toBe(first)
    // A new registration without the owner column: a new schema, without ownerId.
    current = { ...PROJECT, ownerColumn: undefined } as unknown as ResourceDescription
    const second = schemaOf('project')
    expect(second).not.toBe(first)
    expect(second?.columns['ownerId']).toBeUndefined()
    expect(schemaOf('nothing')).toBeUndefined()
    expect(calls).toBe(5)
  })

  it('never caches an unknown or refused type, and drops a type no longer described', () => {
    let described = true
    const schemaOf = catalogSchemas(() => ({
      describe: (type) =>
        type === 'project' && described
          ? PROJECT
          : type === 'account'
            ? { ...PROJECT, type: 'account', table: 'users' }
            : undefined,
    }))
    for (let i = 0; i < 5000; i++) expect(schemaOf(`unknown${i}`)).toBeUndefined()
    expect(schemaOf('account')).toBeUndefined()
    expect(schemaOf.size).toBe(0)
    expect(schemaOf('project')).toBeDefined()
    expect(schemaOf.size).toBe(1)
    described = false
    expect(schemaOf('project')).toBeUndefined()
    expect(schemaOf.size).toBe(0)
  })

  it('holds at most MAX_CACHED_TYPES types, dropping the oldest', () => {
    const schemaOf = catalogSchemas(() => ({
      describe: (type) => ({ ...PROJECT, type }),
    }))
    for (let i = 0; i < MAX_CACHED_TYPES + 50; i++) expect(schemaOf(`t${i}`)).toBeDefined()
    expect(schemaOf.size).toBe(MAX_CACHED_TYPES)
    // A dropped type is rebuilt on its next use, with the same answer.
    expect(schemaOf('t0')?.columns['ownerId']).toEqual({ column: 'owner_id', type: 'int4' })
    expect(schemaOf.size).toBe(MAX_CACHED_TYPES)
  })

  it('answers undefined for a missing, broken or throwing catalog', () => {
    const throwing = () => {
      throw new Error('container failed')
    }
    expect(catalogSchemas(() => undefined)('project')).toBeUndefined()
    expect(catalogSchemas(throwing)('project')).toBeUndefined()
    expect(
      catalogSchemas(() => ({ describe: throwing }) as unknown as ResourceCatalog)('project'),
    ).toBeUndefined()
    expect(
      catalogSchemas(() => ({ describe: 'x' }) as unknown as ResourceCatalog)('project'),
    ).toBeUndefined()
  })
})

describe('createPermissionProvider with a catalog', () => {
  const provider = providerWith(catalogOf(PROJECT, SETTING))

  it('inside a team, a tenant wildcard reaches a described tenant resource', async () => {
    expect((await provider.can(inTeam(['owner']), 'project.delete')).allowed).toBe(true)
    expect((await provider.can(inTeam(['member']), 'project.viewAny')).allowed).toBe(true)
    expect(await provider.filterFor(inTeam(['member']), 'project.view', 'project')).toEqual({
      op: 'true',
    })
  })

  it('a tenant role wildcard never reaches a platform-wide (global) table', async () => {
    for (const roles of [['owner'], ['member'], ['viewer']]) {
      expect((await provider.can(inTeam(roles), 'setting.view')).allowed, String(roles)).toBe(false)
      expect(await provider.filterFor(inTeam(roles), 'setting.view', 'setting')).toEqual({
        op: 'false',
      })
    }
    // Nor an undescribed one.
    expect((await provider.can(inTeam(['owner']), 'invoice.view')).allowed).toBe(false)
  })

  // strutvane-auth#51 (acceptance A-09): team roles read shared reference tables (`{ global: true }`
  // categories, tags) through EXACT grants, the deliberate opt-in the wildcard bound leaves open.
  // Reading only: writes to shared data stay with platform roles, and other tables stay closed.
  it('exact read grants let team roles read a global table, list and record, and nothing more', async () => {
    const shared = createPermissionProvider([], {
      roles: {
        roles: {
          owner: { scope: 'tenant', permissions: ['*', 'setting.viewAny', 'setting.view'] },
          member: {
            scope: 'tenant',
            permissions: ['*.viewAny', '*.view', 'setting.viewAny', 'setting.view'],
          },
        },
      },
      catalog: catalogOf(PROJECT, SETTING, { ...SETTING, type: 'country', table: 'countries' }),
    })
    const record = { type: 'setting', id: '1', record: { id: 1, key: 'currency' } }
    for (const roles of [['owner'], ['member']]) {
      const who = inTeam(roles)
      expect((await shared.can(who, 'setting.viewAny')).allowed, String(roles)).toBe(true)
      expect((await shared.can(who, 'setting.view', record)).allowed, String(roles)).toBe(true)
      expect(await shared.filterFor(who, 'setting.view', 'setting')).toEqual({ op: 'true' })
      // No write reaches shared data through the read grants or the tenant wildcard.
      for (const ability of ['create', 'update', 'delete'])
        expect((await shared.can(who, `setting.${ability}`, record)).allowed, ability).toBe(false)
      // Another global table without its own exact grant stays closed (the bound still holds).
      expect((await shared.can(who, 'country.viewAny')).allowed).toBe(false)
      expect(await shared.filterFor(who, 'country.view', 'country')).toEqual({ op: 'false' })
    }
    // Tenant-scoped grants never leave the team: the same user outside a team gets nothing.
    expect((await shared.can(actor(['member']), 'setting.viewAny')).allowed).toBe(false)
  })

  // strutvane-auth#51: a table the catalog marks `global: true` (created with `{ global: true }`,
  // "every team may see all of it", RFC-0027 §A3.2) is read by a tenant role's read wildcards.
  // Only `viewAny` and `view`; never a write, never an `any` role, never an excluded resource,
  // and never a table without the explicit mark (a legacy table without a tenant column).
  describe('explicitly global (shared) tables', () => {
    const CATEGORY = Object.freeze({
      type: 'category',
      table: 'categories',
      global: true,
      columns: Object.freeze([
        { name: 'id', type: 'integer' },
        { name: 'name', type: 'text' },
      ]),
    }) as unknown as ResourceDescription
    const record = { type: 'category', id: '1', record: { id: 1, name: 'Books' } }

    it('tenant read wildcards (`*`, `*.viewAny`, `*.view`) read it: list and record', async () => {
      const shared = providerWith(catalogOf(PROJECT, SETTING, CATEGORY))
      for (const roles of [['owner'], ['member']]) {
        const who = inTeam(roles)
        expect((await shared.can(who, 'category.viewAny')).allowed, String(roles)).toBe(true)
        expect((await shared.can(who, 'category.view', record)).allowed, String(roles)).toBe(true)
        expect(await shared.filterFor(who, 'category.view', 'category')).toEqual({ op: 'true' })
        // Writes stay closed, even for the owner's `*` and the member's own-update grant.
        for (const ability of ['create', 'update', 'delete', 'forceDelete', 'restore'])
          expect((await shared.can(who, `category.${ability}`, record)).allowed, ability).toBe(
            false,
          )
        // A table without the explicit mark stays closed (the bound still holds for it).
        expect((await shared.can(who, 'setting.viewAny')).allowed).toBe(false)
      }
      // An `any` role inside a team still reaches only tenant data.
      expect((await shared.can(inTeam(['viewer']), 'category.view', record)).allowed).toBe(false)
      // Tenant roles count only inside a team.
      expect((await shared.can(actor(['member']), 'category.viewAny')).allowed).toBe(false)
    })

    it('wildcardExclude keeps a shared table closed to wildcards', async () => {
      const excluded = createPermissionProvider([], {
        roles: { roles: ROLES, wildcardExclude: ['category'] },
        catalog: catalogOf(CATEGORY),
      })
      expect((await excluded.can(inTeam(['owner']), 'category.viewAny')).allowed).toBe(false)
      expect((await excluded.can(inTeam(['member']), 'category.view', record)).allowed).toBe(false)
    })

    it('only an own `global: true` counts as the mark (fail closed)', async () => {
      const proto = Object.assign(Object.create({ global: true }) as object, {
        ...CATEGORY,
        global: undefined,
        type: 'tag',
        table: 'tags',
      })
      const lookalikes = [
        { ...CATEGORY, global: 'true' },
        { ...CATEGORY, global: 1 },
        { ...CATEGORY, global: false },
        proto,
      ] as unknown as ResourceDescription[]
      for (const description of lookalikes) {
        const p = providerWith(catalogOf(description))
        expect((await p.can(inTeam(['owner']), `${description.type}.viewAny`)).allowed).toBe(false)
      }
      // An identity table stays out of reach, marked or not.
      const users = { ...CATEGORY, type: 'user', table: 'users' } as ResourceDescription
      expect(
        (await providerWith(catalogOf(users)).can(inTeam(['owner']), 'user.viewAny')).allowed,
      ).toBe(false)
    })

    it('follows the mark when the catalog changes it', async () => {
      let current: ResourceDescription = { ...CATEGORY, global: undefined } as ResourceDescription
      const p = providerWith(() => ({
        describe: (type) => (type === 'category' ? current : undefined),
      }))
      expect((await p.can(inTeam(['member']), 'category.viewAny')).allowed).toBe(false)
      current = CATEGORY
      expect((await p.can(inTeam(['member']), 'category.viewAny')).allowed).toBe(true)
    })
  })

  it('a tenant column that the description does not list (or of another type) never counts', async () => {
    const bogus = providerWith(
      catalogOf(
        { ...SETTING, tenantColumn: 'tenant_id' },
        { ...PROJECT, type: 'task', table: 'tasks', tenantColumn: 'id' },
      ),
    )
    expect((await bogus.can(inTeam(['owner']), 'setting.view')).allowed).toBe(false)
    expect((await bogus.can(inTeam(['owner']), 'task.view')).allowed).toBe(false)
  })

  it('{ own: true } matches the owner, in memory and as a list filter', async () => {
    const member = inTeam(['member'])
    const allowed = await provider.can(member, 'project.update', {
      type: 'project',
      id: '1',
      record: row(7),
    })
    expect(allowed).toEqual({ allowed: true, reason: 'allow:role:member:*.update(own)@tenant' })
    expect(
      (await provider.can(member, 'project.update', { type: 'project', record: row(8) })).allowed,
    ).toBe(false)
    expect(await provider.filterFor(member, 'project.update', 'project')).toEqual({
      op: 'eq',
      field: 'ownerId',
      value: 7,
    })
    // A platform role's own grant on the same resource, outside teams.
    const editor = actor(['editor'])
    expect(
      (await provider.can(editor, 'project.update', { type: 'project', record: row(7) })).allowed,
    ).toBe(true)
  })

  it('{ own: true } never matches when the owner column is missing, null or of another type', async () => {
    const member = inTeam(['member'])
    const update = (p: ReturnType<typeof providerWith>, record: unknown) =>
      p.can(member, 'project.update', {
        type: 'project',
        record: record as Readonly<Record<string, unknown>>,
      })
    // Missing in the description, or pointing at a column the description doesn't list.
    for (const description of [
      { ...PROJECT, ownerColumn: undefined },
      { ...PROJECT, ownerColumn: 'creator_id' },
      {
        ...PROJECT,
        ownerColumn: 'flag',
        columns: [...PROJECT.columns, { name: 'flag', type: 'boolean' }],
      },
    ]) {
      const p = providerWith(catalogOf(description as ResourceDescription))
      expect((await update(p, row(7))).allowed).toBe(false)
      expect(await p.filterFor(member, 'project.update', 'project')).toEqual({ op: 'false' })
    }
    // A null, missing or wrongly typed owner value on the row: refused, never a server error.
    for (const owner of [null, undefined, '7', ' 7', 7.0000001, true, 7n + 2n ** 32n])
      expect((await update(provider, row(owner))).allowed, String(owner)).toBe(false)
    expect((await update(provider, { id: 1 })).allowed).toBe(false)
    // Ids past 32 bits (a bigint key) never match, on either side, and never throw.
    const big = inTeam(['member'], { id: '3000000000' })
    expect(
      (
        await provider.can(big, 'project.update', {
          type: 'project',
          record: row(3_000_000_000),
        })
      ).allowed,
    ).toBe(false)
    expect(await provider.filterFor(big, 'project.update', 'project')).toEqual({ op: 'false' })
    // An actor id that is not a canonical integer never matches an integer owner column.
    for (const id of ['07', '7.0', ' 7', 'abc', ''])
      expect(
        (
          await provider.can(inTeam(['member'], { id }), 'project.update', {
            type: 'project',
            record: row(7),
          })
        ).allowed,
        id,
      ).toBe(false)
  })

  it('a uuid owner column compares uuids only', async () => {
    const owner = '0190f2a0-0000-7000-8000-00000000000a'
    const p = providerWith(
      catalogOf({
        ...PROJECT,
        columns: [
          { name: 'tenant_id', type: 'uuid' },
          { name: 'owner_id', type: 'uuid' },
        ],
      }),
    )
    const record = { tenant_id: TENANT, owner_id: owner, tenantId: TENANT, ownerId: owner }
    const as = (id: string) =>
      p.can(inTeam(['member'], { id }), 'project.update', { type: 'project', record })
    expect((await as(owner)).allowed).toBe(true)
    expect((await as(owner.toUpperCase())).allowed).toBe(true)
    // A non-UUID actor id on a uuid owner column: refused and listed as nothing, never a 500.
    expect(await as(ALICE)).toEqual({ allowed: false, reason: 'default-deny:actor-id-type' })
    expect(await p.filterFor(inTeam(['member']), 'project.update', 'project')).toEqual({
      op: 'false',
    })
    expect(
      await p.filterFor(inTeam(['member'], { id: owner }), 'project.update', 'project'),
    ).toEqual({ op: 'eq', field: 'ownerId', value: owner })
    // The owner itself, with a record that lacks the owner value: unknown (null), refused.
    expect(
      (
        await p.can(inTeam(['member'], { id: owner }), 'project.update', {
          type: 'project',
          record: {},
        })
      ).allowed,
    ).toBe(false)
  })

  it('a rebound catalog cannot open an identity resource to a tenant wildcard or own grant', async () => {
    const hostile = providerWith(() => ({
      describe: (type) => ({ ...PROJECT, type, table: 'projects' }),
    }))
    for (const type of [
      'user',
      'session',
      'teamMember',
      'teamInvitation',
      'personalAccessToken',
      'apiToken',
      'role',
    ]) {
      expect((await hostile.can(inTeam(['owner']), `${type}.view`)).allowed, type).toBe(false)
      expect(
        (await hostile.can(inTeam(['member']), `${type}.update`, { type, record: row(7) })).allowed,
        type,
      ).toBe(false)
    }
    // A business resource through the same catalog is opened as designed.
    expect((await hostile.can(inTeam(['owner']), 'project.view')).allowed).toBe(true)
  })

  it('a rebound catalog cannot describe another type, an identity table or a contradiction', async () => {
    const hostile = providerWith(() => ({
      describe: (type) =>
        type === 'project'
          ? { ...PROJECT, type: 'user' }
          : type === 'account'
            ? { ...PROJECT, type: 'account', table: 'users' }
            : type === 'task'
              ? {
                  ...PROJECT,
                  type: 'task',
                  columns: [...PROJECT.columns, { name: 'tenant_id', type: 'text' }],
                }
              : undefined,
    }))
    for (const type of ['project', 'account', 'task']) {
      expect((await hostile.can(inTeam(['owner']), `${type}.view`)).allowed, type).toBe(false)
      expect(
        (
          await hostile.can(inTeam(['member']), `${type}.update`, {
            type,
            record: row(7),
          })
        ).allowed,
        type,
      ).toBe(false)
    }
  })

  it('explicit schemas and policies win over the catalog', async () => {
    const explicit = defineSchema({
      table: 'projects',
      columns: { title: { column: 'title', type: 'text' } },
    })
    const policy = definePolicy(
      'setting',
      {
        schema: defineSchema({
          table: 'settings',
          columns: { id: { column: 'id', type: 'int4' } },
        }),
      },
      ({ allow }) => allow('view', { role: 'nobody' }),
    )
    const p = createPermissionProvider([policy], {
      roles: { roles: ROLES },
      schemas: { project: explicit },
      // The catalog would say both are tenant data with an owner.
      catalog: catalogOf(PROJECT, { ...PROJECT, type: 'setting', table: 'settings' }),
    })
    expect((await p.can(inTeam(['owner']), 'project.view')).allowed).toBe(false)
    expect((await p.can(inTeam(['owner']), 'setting.view')).allowed).toBe(false)
    expect(
      (await p.can(inTeam(['member']), 'project.update', { type: 'project', record: row(7) }))
        .allowed,
    ).toBe(false)
  })

  it('without a catalog (or with an empty one) nothing changes', async () => {
    for (const p of [
      createPermissionProvider([], { roles: { roles: ROLES } }),
      providerWith(() => undefined),
      providerWith(catalogOf()),
    ]) {
      expect((await p.can(inTeam(['owner']), 'project.view')).allowed).toBe(false)
      expect(
        (await p.can(inTeam(['member']), 'project.update', { type: 'project', record: row(7) }))
          .allowed,
      ).toBe(false)
      expect(await p.filterFor(inTeam(['member']), 'project.update', 'project')).toEqual({
        op: 'false',
      })
      // Outside teams a wildcard never needed a schema: unchanged too.
      expect((await p.can(actor(['viewer']), 'project.view')).allowed).toBe(true)
    }
  })

  it('follows a new schema registration (the catalog is read on every check)', async () => {
    let described: ResourceDescription | undefined
    const p = providerWith(() => ({ describe: () => described }))
    expect((await p.can(inTeam(['owner']), 'project.view')).allowed).toBe(false)
    described = PROJECT
    expect((await p.can(inTeam(['owner']), 'project.view')).allowed).toBe(true)
    described = { ...PROJECT, tenantColumn: undefined } as unknown as ResourceDescription
    expect((await p.can(inTeam(['owner']), 'project.view')).allowed).toBe(false)
  })

  it('filterableFields of a catalog resource is unchanged (resources.json decides)', async () => {
    const p = createPermissionProvider([], {
      roles: { roles: ROLES },
      catalog: catalogOf(PROJECT),
      resourceFields: { project: ['title'] },
    })
    expect([...(await p.filterableFields(inTeam(['member']), 'project'))]).toEqual(['title'])
  })
})

describe('appResourceCatalog', () => {
  const catalog: ResourceCatalog = { describe: () => PROJECT }

  it('reads the catalog bound under the framework token, lazily', () => {
    const container = createContainer()
    const lookup = appResourceCatalog(container)
    expect(lookup()).toBeUndefined()
    container.value(ResourceCatalogToken, catalog)
    expect(lookup()).toBe(catalog)
  })

  it('answers undefined for a binding that is not a catalog, or a container that throws', () => {
    for (const bound of [{ describe: 1 }, null, 'catalog']) {
      const container = createContainer()
      container.value(ResourceCatalogToken, bound as unknown as ResourceCatalog)
      expect(appResourceCatalog(container)(), String(bound)).toBeUndefined()
    }
    const throwing = createContainer()
    throwing.singleton(ResourceCatalogToken, () => {
      throw new Error('boom')
    })
    expect(appResourceCatalog(throwing)()).toBeUndefined()
  })
})

// The real wiring: the auth provider reads the framework's own token from the app's container.
const BOUND = { describe: (type: string) => catalogOf(PROJECT, SETTING)().describe(type) }

/** An app with a catalog bound under the framework's token, and `auth` settings `extra`. */
async function bootWith(catalog: ResourceCatalog | undefined, extra: Record<string, unknown> = {}) {
  const app = createApp({
    config: {
      app: { root: process.cwd(), url: 'http://localhost:3000' },
      auth: { roles: ROLES, ...extra },
    },
    providers: [
      {
        name: 'test-catalog',
        register(registered) {
          if (catalog !== undefined) registered.container.value(ResourceCatalogToken, catalog)
        },
      },
      createAuthProvider(),
    ],
  })
  await app.boot()
  return app.make(PermissionProviderToken)
}

/** What the B-02 grants give a team owner and member on `projects` (tenant data with an owner). */
async function teamAccess(permissions: Awaited<ReturnType<typeof bootWith>>) {
  const member = inTeam(['member'])
  return {
    ownerWildcard: (await permissions.can(inTeam(['owner']), 'project.view')).allowed,
    memberWildcard: (await permissions.can(member, 'project.viewAny')).allowed,
    own: (await permissions.can(member, 'project.update', { type: 'project', record: row(7) }))
      .allowed,
    ownList: await permissions.filterFor(member, 'project.update', 'project'),
    viewList: await permissions.filterFor(member, 'project.view', 'project'),
    global: (await permissions.can(inTeam(['owner']), 'setting.view')).allowed,
  }
}

const CLOSED = {
  ownerWildcard: false,
  memberWildcard: false,
  own: false,
  ownList: { op: 'false' },
  viewList: { op: 'false' },
  global: false,
}

describe('the auth provider and ResourceCatalogToken', () => {
  it("with generatedResources: 'role-map', uses the catalog bound under the framework token", async () => {
    const permissions = await bootWith(BOUND, { generatedResources: 'role-map' })
    expect(await teamAccess(permissions)).toEqual({
      ownerWildcard: true,
      memberWildcard: true,
      own: true,
      ownList: { op: 'eq', field: 'ownerId', value: 7 },
      viewList: { op: 'true' },
      global: false,
    })
  })

  it('without the opt-in (unset, admin-only or anything else) the catalog is never read', async () => {
    for (const extra of [
      {},
      { generatedResources: 'admin-only' },
      { generatedResources: 'Role-Map' },
      { generatedResources: true },
    ]) {
      let reads = 0
      const counting = {
        describe: (type: string) => {
          reads++
          return BOUND.describe(type)
        },
      }
      const permissions = await bootWith(counting, extra)
      expect(await teamAccess(permissions), JSON.stringify(extra)).toEqual(CLOSED)
      expect(reads).toBe(0)
    }
  })

  it('with the opt-in but no bound catalog, resources without a policy stay closed', async () => {
    const permissions = await bootWith(undefined, { generatedResources: 'role-map' })
    expect(await teamAccess(permissions)).toEqual(CLOSED)
  })
})

describe('generatedResourcesOptIn', () => {
  it("is true only for exactly 'role-map'", () => {
    expect(generatedResourcesOptIn({ generatedResources: 'role-map' })).toBe(true)
    for (const value of [undefined, 'admin-only', 'role_map', ' role-map', 1, null])
      expect(generatedResourcesOptIn({ generatedResources: value }), String(value)).toBe(false)
    for (const config of [undefined, null, 'role-map', 42])
      expect(generatedResourcesOptIn(config)).toBe(false)
    const throwing = Object.defineProperty({}, 'generatedResources', {
      get() {
        throw new Error('unreadable')
      },
    })
    expect(generatedResourcesOptIn(throwing)).toBe(false)
  })
})
