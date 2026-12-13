// Acceptance 2026-12-13 (found with charts N-08): with the app's role map (`admin: ['*']`) and no
// auth policy for a resource, `can(admin, 'projects.viewAny')` was allowed but
// `filterableFields(admin, 'projects')` was EMPTY, because the provider knew no field of a
// role-only resource. Admins then saw no chart metrics and could not filter or sort.
//
// The class: for a resource without a policy, an actor whose roles may view it can filter every
// readable field of the app's generated resources (`.strutvane/resources.json`), never a hidden
// one; an actor who may not view it gets nothing; anything unreadable fails closed.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Actor } from '@strutvane/framework/contracts'
import { createApp, PermissionProviderToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, test } from 'vitest'
import { createPermissionProvider } from '../src/policy/provider.ts'
import { createAuthProvider } from '../src/provider.ts'
import { readResourceFields } from '../src/resource-fields.ts'

const dirs: string[] = []
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

const field = (name: string, hidden = false) => ({ name, hidden })

/** An app folder with `.strutvane/resources.json` as `node strut migrate` writes it. */
function appWith(resources: unknown): string {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-resfields-'))
  dirs.push(root)
  mkdirSync(join(root, '.strutvane'))
  writeFileSync(
    join(root, '.strutvane', 'resources.json'),
    typeof resources === 'string' ? resources : JSON.stringify(resources),
  )
  return root
}

const PROJECTS = {
  version: 1,
  resources: [
    {
      table: 'projects',
      fields: [
        field('id'),
        field('name'),
        field('status'),
        field('api_secret', true),
        { name: 'no_flag' },
        field('bad name'),
      ],
    },
    { table: 'audit_rows', internal: true, fields: [field('id')] },
  ],
}

const actor = (roles: string[]): Actor => ({ id: '1', type: 'user', roles, attrs: {} })
const admin = actor(['admin'])
const member = actor(['member'])
const ROLES = {
  roles: { admin: { permissions: ['*'] }, member: { permissions: ['invoice.viewAny'] } },
}

describe('readResourceFields', () => {
  test('readable fields per table: hidden, unflagged and unsafe names and internal tables are left out', () => {
    const { fields, problems } = readResourceFields(appWith(PROJECTS))
    expect(fields['projects']).toEqual(['id', 'name', 'status'])
    expect(fields['audit_rows']).toBeUndefined()
    expect(problems).toEqual([])
  })

  test('fails closed: no file, bad JSON, an unknown version or a bad entry give no field', () => {
    const empty = mkdtempSync(join(tmpdir(), 'sv-auth-resfields-'))
    dirs.push(empty)
    expect(readResourceFields(empty)).toEqual({ fields: {}, problems: [] })
    expect(readResourceFields(appWith('{ not json')).problems[0]).toMatch(/not valid JSON/)
    expect(readResourceFields(appWith({ ...PROJECTS, version: 2 })).problems[0]).toMatch(
      /format version 1/,
    )
    const bad = readResourceFields(
      appWith({ version: 1, resources: [{ table: 'x; DROP', fields: [field('id')] }, 7] }),
    )
    expect(bad.fields).toEqual({})
    expect(bad.problems).toHaveLength(2)
  })
})

describe('filterableFields on a resource without a policy', () => {
  const p = createPermissionProvider([], {
    roles: ROLES,
    resourceFields: readResourceFields(appWith(PROJECTS)).fields,
  })

  test('a role that may view it gets every readable field; one that may not gets none', async () => {
    expect((await p.can(admin, 'projects.viewAny')).allowed).toBe(true)
    expect([...(await p.filterableFields(admin, 'projects'))]).toEqual(['id', 'name', 'status'])
    expect((await p.can(member, 'projects.viewAny')).allowed).toBe(false)
    expect((await p.filterableFields(member, 'projects')).size).toBe(0)
    expect((await p.filterableFields(null, 'projects')).size).toBe(0)
  })

  test('hidden fields never; unknown resources and narrowed tokens fail closed', async () => {
    expect((await p.filterableFields(admin, 'projects')).has('api_secret')).toBe(false)
    expect((await p.filterableFields(admin, 'audit_rows')).size).toBe(0)
    expect((await p.filterableFields(admin, 'nothing')).size).toBe(0)
    const token = { ...admin, attrs: { tokenAbilities: ['invoice.*'] } }
    expect((await p.filterableFields(token, 'projects')).size).toBe(0)
    const listing = { ...admin, attrs: { tokenAbilities: ['projects.viewAny'] } }
    expect((await p.filterableFields(listing, 'projects')).size).toBe(3)
  })

  test('the app provider reads the generated resources.json at boot', async () => {
    const root = appWith(PROJECTS)
    const app = createApp({
      config: { app: { root, url: 'http://localhost:3000' }, auth: ROLES },
      providers: [createAuthProvider()],
    })
    await app.boot()
    try {
      const permissions = app.make(PermissionProviderToken)
      expect(await permissions.filterableFields?.(admin, 'projects')).toEqual(
        new Set(['id', 'name', 'status']),
      )
      expect(await permissions.filterableFields?.(member, 'projects')).toEqual(new Set())
    } finally {
      await app.shutdown()
    }
  })
})
