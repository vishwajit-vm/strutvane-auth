// Add-on permissions inside a team (vishwajit-vm/strutvane-auth#29).
//
// @strutvane/dashboards checks `dashboards.<name>` and `<model>.viewAny`; @strutvane/charts checks
// `<resource>.viewAny`. A tenant role's `*` is bounded on purpose: inside a tenant a resource
// wildcard reaches only resources whose schema has a `tenantId` column, because anyone who signs up
// can create a team and hold its `owner` role. `dashboards` is a permission namespace, not tenant
// data (auth can't know what a dashboard shows), so `*` doesn't cover it; the documented grant is
// `'dashboards.*'` (or exact names). These tests pin every case of the issue, and prove that the
// grants the README recommends never reach past their own resource: no prefix, suffix or
// segment-boundary match, no other resource, never outside a tenant for a tenant role.
import type {
  Actor,
  Permission,
  ResourceCatalog,
  ResourceDescription,
} from '@strutvane/framework/contracts'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { PolicyDefinitionError } from '../src/errors.ts'
import { createPermissionProvider } from '../src/policy/provider.ts'
import { compileRoleMap, type RoleMapConfig } from '../src/policy/roles.ts'
import { defineSchema, type ModelSchema } from '../src/policy/schema.ts'

const TENANT = '0190f2a0-0000-7000-8000-0000000000a1'

const actor = (roles: readonly string[], tenantId?: string): Actor => ({
  id: '7',
  type: 'user',
  roles: [...roles],
  attrs: {},
  ...(tenantId === undefined ? {} : { tenantId }),
})
const inTeam = (roles: readonly string[]): Actor => actor(roles, TENANT)

/** A team-owned model, as the framework's catalog describes `posts`. */
const POST: ResourceDescription = Object.freeze({
  type: 'post',
  table: 'posts',
  tenantColumn: 'tenant_id',
  columns: Object.freeze([
    { name: 'id', type: 'integer' },
    { name: 'tenant_id', type: 'uuid' },
    { name: 'title', type: 'text' },
  ]),
}) as ResourceDescription

/** A platform-wide model (no tenant column): its numbers cover every team. */
const COUNTRY: ResourceDescription = Object.freeze({
  type: 'country',
  table: 'countries',
  columns: Object.freeze([
    { name: 'id', type: 'integer' },
    { name: 'name', type: 'text' },
  ]),
}) as ResourceDescription

const catalogOf =
  (...descriptions: ResourceDescription[]) =>
  (): ResourceCatalog => ({ describe: (type) => descriptions.find((d) => d.type === type) })

/** The issue's role map: a team owner with `*`, a platform admin with `*`. */
const ISSUE_ROLES: RoleMapConfig = {
  roles: {
    admin: { permissions: ['*'] },
    owner: { scope: 'tenant', permissions: ['*'] },
  },
}

/** What the README recommends for add-ons: keep `*`, name the add-on's namespace. */
const DOCUMENTED_ROLES: RoleMapConfig = {
  roles: {
    admin: { permissions: ['*'] },
    owner: { scope: 'tenant', permissions: ['*', 'dashboards.*'] },
    member: { scope: 'tenant', permissions: ['*.viewAny', 'dashboards.sales'] },
  },
}

describe('issue #29: what a team role `*` covers', () => {
  const provider = createPermissionProvider([], {
    roles: ISSUE_ROLES,
    catalog: catalogOf(POST, COUNTRY),
  })
  const owner = inTeam(['owner'])

  it('does not cover dashboards.<name> inside a team (a namespace, not tenant data)', async () => {
    for (const name of ['sales', 'content', 'admin']) {
      expect(await provider.can(owner, `dashboards.${name}`)).toEqual({
        allowed: false,
        reason: 'default-deny:no-policy',
      })
      expect(await provider.filterFor(owner, `dashboards.${name}`, 'dashboards')).toEqual({
        op: 'false',
      })
    }
  })

  it('covers <model>.viewAny for a team-owned model the catalog describes', async () => {
    expect((await provider.can(owner, 'post.viewAny')).allowed).toBe(true)
    expect(await provider.filterFor(owner, 'post.viewAny', 'post')).toEqual({ op: 'true' })
  })

  it('does not cover <model>.viewAny for a platform-wide model (numbers across every team)', async () => {
    expect((await provider.can(owner, 'country.viewAny')).allowed).toBe(false)
    expect(await provider.filterFor(owner, 'country.viewAny', 'country')).toEqual({ op: 'false' })
  })

  it('does not cover a name the catalog does not describe (a table name such as posts)', async () => {
    // The catalog's resource names are singular camelCase model names (`post`); `posts.viewAny`
    // is another resource, unknown to auth, so a tenant wildcard fails closed on it.
    expect((await provider.can(owner, 'posts.viewAny')).allowed).toBe(false)
  })

  it('without the catalog (generatedResources not opted in), no policy-less model is covered', async () => {
    const plain = createPermissionProvider([], { roles: ISSUE_ROLES })
    expect((await plain.can(owner, 'post.viewAny')).allowed).toBe(false)
  })

  it('a platform admin `*` covers all of them outside teams, and none inside one', async () => {
    const admin = actor(['admin'])
    const permissions: readonly Permission[] = [
      'dashboards.sales',
      'post.viewAny',
      'country.viewAny',
      'posts.viewAny',
    ]
    for (const permission of permissions)
      expect((await provider.can(admin, permission)).allowed, permission).toBe(true)
    // A platform role never counts inside a tenant, whatever it holds.
    expect((await provider.can(actor(['admin'], TENANT), 'post.viewAny')).allowed).toBe(false)
  })
})

describe('issue #29: the documented grants', () => {
  const provider = createPermissionProvider([], {
    roles: DOCUMENTED_ROLES,
    catalog: catalogOf(POST, COUNTRY),
  })

  it("'dashboards.*' covers every dashboard inside the team", async () => {
    for (const name of ['sales', 'content', 'admin', 'ops-2026'])
      expect((await provider.can(inTeam(['owner']), `dashboards.${name}`)).allowed, name).toBe(true)
  })

  it("'dashboards.*' never reaches another resource, a lookalike or a malformed name", async () => {
    const owner = inTeam(['owner'])
    // Untyped on purpose: permission strings also come from requests and config at runtime.
    for (const permission of [
      'dashboardsx.sales',
      'dashboard.sales',
      'xdashboards.sales',
      'Dashboards.sales',
      'dashboards_sales.view',
      'dashboards-sales.view',
      'dashboards',
      'dashboards.',
      'dashboards..sales',
      'dashboards.sales.view',
      'dashboards.*',
      'dashboards.sales ',
      ' dashboards.sales',
      'dashboards.sa les',
      'dashboards/sales',
    ])
      expect(
        (await provider.can(owner, permission as Permission)).allowed,
        JSON.stringify(permission),
      ).toBe(false)
  })

  it('an exact grant covers that dashboard only', async () => {
    const member = inTeam(['member'])
    expect((await provider.can(member, 'dashboards.sales')).allowed).toBe(true)
    expect((await provider.can(member, 'dashboards.salesx')).allowed).toBe(false)
    expect((await provider.can(member, 'dashboards.sale')).allowed).toBe(false)
    expect((await provider.can(member, 'dashboards.content')).allowed).toBe(false)
  })

  it('a tenant role grant never counts outside a tenant', async () => {
    for (const roles of [['owner'], ['member']])
      expect((await provider.can(actor(roles), 'dashboards.sales')).allowed, String(roles)).toBe(
        false,
      )
  })

  it("a namespace in wildcardExclude can't be granted with '<namespace>.*'", () => {
    expect(() =>
      compileRoleMap({ ...DOCUMENTED_ROLES, wildcardExclude: ['dashboards'] }),
    ).toThrowError(PolicyDefinitionError)
  })
})

// ---------------------------------------------------------------------------------------------
// Properties: a pattern matches exactly its own segments, never across a segment boundary.

const RESOURCE = /^[a-z][a-zA-Z0-9_-]{0,15}$/
const ACTION = /^[a-zA-Z][a-zA-Z0-9_-]{0,15}$/
const resourceArb = fc.stringMatching(RESOURCE)
const actionArb = fc.stringMatching(ACTION)

/** Lookalikes of a name that still pass `rule`: prefixes, suffixes, case changes, separators. */
const lookalikes = (name: string, rule: RegExp = RESOURCE): string[] =>
  [
    `${name}x`,
    `${name}s`,
    `x${name}`,
    `${name}_`,
    `${name}-x`,
    name.length > 1 ? name.slice(0, -1) : `${name}${name}`,
    name.toUpperCase(),
    `${name[0]?.toUpperCase() ?? ''}${name.slice(1)}`,
  ].filter((candidate) => candidate !== name && rule.test(candidate))

const TENANT_DATA: ModelSchema = defineSchema({
  table: 'tenant_rows',
  columns: { id: { column: 'id', type: 'uuid' }, tenantId: { column: 'tenant_id', type: 'uuid' } },
})
const PLATFORM_DATA: ModelSchema = defineSchema({
  table: 'platform_rows',
  columns: { id: { column: 'id', type: 'uuid' } },
})
const SCHEMAS: readonly (ModelSchema | undefined)[] = [undefined, TENANT_DATA, PLATFORM_DATA]

describe('properties: wildcards stay inside their segment', () => {
  it("'<r>.*' matches resource r exactly, with any action, and no lookalike", () => {
    fc.assert(
      fc.property(resourceArb, actionArb, fc.boolean(), (resource, action, team) => {
        const layer = compileRoleMap({
          roles: { owner: { scope: 'tenant', permissions: [`${resource}.*`] } },
        })
        const who = team ? inTeam(['owner']) : actor(['owner'])
        // A tenant role counts only inside a tenant; inside one, an exact resource needs no schema.
        for (const schema of SCHEMAS)
          expect(layer.grantsFor(who, resource, action, schema).length).toBe(team ? 1 : 0)
        for (const other of lookalikes(resource))
          for (const schema of SCHEMAS)
            expect(layer.grantsFor(inTeam(['owner']), other, action, schema)).toEqual([])
      }),
      { numRuns: 400, seed: 2929 },
    )
  })

  it("'<r>.<a>' matches exactly r and a", () => {
    fc.assert(
      fc.property(
        resourceArb,
        actionArb,
        resourceArb,
        actionArb,
        (resource, action, otherResource, otherAction) => {
          const layer = compileRoleMap({
            roles: { member: { scope: 'tenant', permissions: [`${resource}.${action}`] } },
          })
          const got = layer.grantsFor(inTeam(['member']), otherResource, otherAction, undefined)
          expect(got.length).toBe(otherResource === resource && otherAction === action ? 1 : 0)
          for (const other of lookalikes(resource))
            expect(layer.grantsFor(inTeam(['member']), other, action, undefined)).toEqual([])
          for (const other of lookalikes(action, ACTION))
            expect(layer.grantsFor(inTeam(['member']), resource, other, undefined)).toEqual([])
        },
      ),
      { numRuns: 400, seed: 2930 },
    )
  })

  it("'*' and '*.<a>' inside a tenant reach only tenant data, never an unknown or platform resource", () => {
    fc.assert(
      fc.property(resourceArb, actionArb, actionArb, (resource, action, asked) => {
        const layer = compileRoleMap({
          roles: { owner: { scope: 'tenant', permissions: ['*', `*.${action}`] } },
        })
        const team = inTeam(['owner'])
        expect(layer.grantsFor(team, resource, asked, undefined)).toEqual([])
        expect(layer.grantsFor(team, resource, asked, PLATFORM_DATA)).toEqual([])
        expect(layer.grantsFor(team, resource, asked, TENANT_DATA).length).toBe(
          asked === action ? 2 : 1,
        )
      }),
      { numRuns: 400, seed: 2931 },
    )
  })

  it('the provider refuses any permission string that is not exactly <resource>.<action>', async () => {
    const provider = createPermissionProvider([], {
      roles: { roles: { admin: { permissions: ['*'] } } },
    })
    const admin = actor(['admin'])
    await fc.assert(
      fc.asyncProperty(
        resourceArb,
        actionArb,
        fc.constantFrom('.', '..', ' ', '/', ':', '\n', '\u0000', '.*', '*'),
        fc.boolean(),
        async (resource, action, junk, before) => {
          const permission = before
            ? `${resource}${junk}.${action}`
            : `${resource}.${action}${junk}`
          expect(await provider.can(admin, permission as Permission)).toEqual({
            allowed: false,
            reason: 'default-deny:invalid-permission',
          })
        },
      ),
      { numRuns: 300, seed: 2932 },
    )
  })
})
