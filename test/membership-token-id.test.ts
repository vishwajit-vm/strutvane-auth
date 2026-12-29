// auth#32: a team-bound personal access token is bound to the membership's own random id
// (`team_members.membership_id`), never to the row key (`team_members.seq`). Driven through the
// native engine and `authenticateRequest` (the provider's resolver order) on every store that
// runs in the unit gate: memory, SQLite and PostgreSQL (PGlite). The MySQL/MariaDB store runs the
// same store contract and the collision and race checks on real servers in
// `test/integration/mysql-identity.test.ts`.
import type { Actor } from '@strutvane/framework/contracts'
import { describe, expect, test } from 'vitest'
import type { AuthStore } from '../src/engine/ports/store.ts'
import { isMissingMembershipColumn } from '../src/engine/store/membership-id.ts'
import { memoryAuthStore } from '../src/engine/store/memory.ts'
import { postgresAuthStore } from '../src/engine/store/postgres.ts'
import { sqliteAuthStore } from '../src/engine/store/sqlite.ts'
import { createNativeEngine } from '../src/identity/native.ts'
import { authenticateRequest } from '../src/middleware/core.ts'
import { headerResolver, sessionResolver, tokenTeamResolver } from '../src/tenancy/resolver.ts'
import { pgliteSchemaClient } from './engine/helpers/pg.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { UUID_V4 } from './support/store-contract.ts'

const BASE = 'http://localhost:3000'
const APP_KEY = `base64:${Buffer.alloc(32, 9).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'a long enough password for membership id tests' // trufflehog:ignore

const RESOLVERS = [
  sessionResolver(),
  tokenTeamResolver(),
  headerResolver({
    trust: ({ actor }) => actor?.type === 'service' && actor.tenantId === undefined,
  }),
]

/** A store plus raw SQL on its tables (`?` placeholders; rewritten to `$n` for PostgreSQL). */
interface Backend {
  readonly store: AuthStore
  readonly exec: (text: string, ...values: unknown[]) => Promise<readonly Record<string, unknown>[]>
}

const sqliteBackend = (prepare?: (db: ReturnType<typeof sqliteWithAuthSchema>) => void) => {
  const db = sqliteWithAuthSchema()
  prepare?.(db)
  const warnings: string[] = []
  return {
    warnings,
    store: sqliteAuthStore(db, { logger: { warn: (m) => warnings.push(m) } }),
    exec: async (text: string, ...values: unknown[]) =>
      db.prepare(text).all(...(values as (string | number | null)[])) as Record<string, unknown>[],
  }
}

const postgresBackend = () => {
  const client = pgliteSchemaClient()
  const warnings: string[] = []
  return {
    warnings,
    client,
    store: postgresAuthStore(client, {
      logger: { warn: (m) => warnings.push(m) },
    }),
    exec: async (text: string, ...values: unknown[]) => {
      let n = 0
      return (
        await client.query(
          text.replace(/\?/g, () => `$${++n}`),
          values,
        )
      ).rows
    },
  }
}

const SQL_BACKENDS: readonly [string, () => Backend][] = [
  ['sqlite', () => sqliteBackend()],
  ['postgres', () => postgresBackend()],
]

const ALL_BACKENDS: readonly [string, () => Backend][] = [
  [
    'memory',
    () => ({
      store: memoryAuthStore(),
      exec: async () => {
        throw new Error('no SQL on the memory store')
      },
    }),
  ],
  ...SQL_BACKENDS,
]

async function setup(backend: Backend) {
  const { store } = backend
  const native = createNativeEngine({
    baseURL: BASE,
    store,
    appKey: APP_KEY,
    config: { features: { teams: true, apiTokens: true }, tokens: { abilities: ['*'] } },
  })
  const { system } = native.auth
  const ada = await system.createUser({ name: 'Ada', email: 'ada@acme.test', password: PASSWORD })
  const bob = await system.createUser({ name: 'Bob', email: 'bob@acme.test', password: PASSWORD })
  const acme = await system.createTeam({ name: 'Acme', slug: 'acme', ownerId: ada.id })
  const globex = await system.createTeam({ name: 'Globex', slug: 'globex', ownerId: ada.id })
  await system.setMember({ teamId: acme.id, userId: bob.id, role: 'member' })
  await system.setMember({ teamId: globex.id, userId: bob.id, role: 'member' })
  const call = async (token: string, tenant?: string) => {
    const headers = new Headers({ authorization: `Bearer ${token}` })
    if (tenant !== undefined) headers.set('x-tenant-id', tenant)
    const outcome = await authenticateRequest(new Request(`${BASE}/api/projects`, { headers }), {
      engine: native,
      tenancy: { resolvers: RESOLVERS },
    })
    return outcome.ok
      ? {
          status: 200,
          actor: outcome.state.actor as Actor | null,
          tenant: outcome.state.tenant?.id,
        }
      : { status: outcome.response.status, actor: null, tenant: undefined }
  }
  /** Bob's token bound to Acme, and the row it was stored as. */
  const bound = async (name = 'acme sync') => {
    const { plainText, token } = await system.createToken({
      userId: bob.id,
      name,
      teamId: acme.id,
    })
    return { plainText, id: token.id }
  }
  return { ...backend, native, system, ada, bob, acme, globex, call, bound }
}

describe.each(ALL_BACKENDS)('auth#32 token binding (%s)', (_name, make) => {
  test('a bound token records the membership id it was bound through, and acts while it holds', async () => {
    const { store, bob, acme, call, bound } = await setup(make())
    const membership = await store.findMember(acme.id, bob.id)
    expect(membership?.membershipId).toMatch(UUID_V4)
    const { plainText } = await bound()
    const token = (await store.listTokens(bob.id))[0]
    expect(token?.teamId).toBe(acme.id)
    expect(token?.teamMembershipId).toBe(membership?.membershipId)
    expect(token?.teamMemberSeq ?? null).toBeNull()
    expect(await call(plainText)).toMatchObject({ status: 200, tenant: acme.id })
    expect((await call(plainText)).actor?.roles).toEqual(['member'])
  })

  test('attack: removed behind the engine (tokens kept) and added back, the old token is refused', async () => {
    const { store, system, bob, acme, call, bound } = await setup(make())
    const { plainText } = await bound()
    const before = (await store.findMember(acme.id, bob.id))?.membershipId
    await store.removeMember(acme.id, bob.id)
    await store.putMember({ teamId: acme.id, userId: bob.id, role: 'owner' })
    const after = (await store.findMember(acme.id, bob.id))?.membershipId
    expect(after).toMatch(UUID_V4)
    expect(after).not.toBe(before)
    // The token row survived (removeMember leaves tokens), and still holds the old id.
    expect((await store.listTokens(bob.id)).map((t) => t.teamMembershipId)).toEqual([before])
    expect((await call(plainText)).status).toBe(403)
    expect((await call(plainText, acme.id)).status).toBe(403)
    expect((await call(plainText, acme.id)).actor).toBeNull()
    const fresh = await system.createToken({ userId: bob.id, name: 'new', teamId: acme.id })
    expect((await call(fresh.plainText)).actor?.roles).toEqual(['owner'])
  })

  test('attack: a token bound to team A is never valid in team B, even where its user is a member', async () => {
    const { store, bob, globex, call, bound } = await setup(make())
    const { plainText } = await bound()
    expect((await store.findMember(globex.id, bob.id))?.membershipId).toMatch(UUID_V4)
    expect((await call(plainText, globex.id)).status).toBe(403)
    expect((await call(plainText, globex.id.toUpperCase())).status).toBe(403)
  })
})

describe.each(SQL_BACKENDS)('auth#32 rows the engine never writes (%s)', (_name, make) => {
  test('attack: the membership row re-created with the SAME row key (a reused counter) never revives a token', async () => {
    const { store, exec, bob, acme, call, bound } = await setup(make())
    const { plainText } = await bound()
    const [row] = await exec(
      'SELECT seq, membership_id FROM team_members WHERE team_id = ? AND user_id = ?',
      acme.id,
      bob.id,
    )
    expect(row).toBeDefined()
    // What an old MySQL after a restart, a sequence reset or a restore can do: the same pair gets a
    // row with the number the removed row had. Only the random id tells them apart.
    await exec('DELETE FROM team_members WHERE team_id = ? AND user_id = ?', acme.id, bob.id)
    await exec(
      'INSERT INTO team_members (seq, team_id, user_id, role, membership_id) VALUES (?, ?, ?, ?, ?)',
      Number(row?.['seq']),
      acme.id,
      bob.id,
      'member',
      '0a7d6c1e-2f3b-4c5d-8e9f-a0b1c2d3e4f5',
    )
    expect((await store.findMember(acme.id, bob.id))?.seq).toBe(Number(row?.['seq']))
    expect((await call(plainText)).status).toBe(403)
    expect((await call(plainText, acme.id)).status).toBe(403)
  })

  test('attack: a token row moved to another team keeps its membership id and is refused there', async () => {
    const { store, exec, bob, globex, call, bound } = await setup(make())
    const { plainText, id } = await bound()
    // Bob IS a member of Globex, with a membership id of his own there.
    expect((await store.findMember(globex.id, bob.id))?.membershipId).toMatch(UUID_V4)
    await exec('UPDATE personal_access_tokens SET team_id = ? WHERE id = ?', globex.id, id)
    expect((await call(plainText)).status).toBe(403)
    expect((await call(plainText, globex.id)).status).toBe(403)
  })

  test('a token bound before the migration (row key only, no membership id) is refused, with no role anywhere', async () => {
    const { exec, bob, acme, call, bound } = await setup(make())
    const { plainText, id } = await bound()
    const [row] = await exec(
      'SELECT seq FROM team_members WHERE team_id = ? AND user_id = ?',
      acme.id,
      bob.id,
    )
    // Exactly what 0.5.3 to 0.5.7 wrote: the current row key, no membership id.
    await exec(
      'UPDATE personal_access_tokens SET team_membership_id = NULL, team_member_seq = ? WHERE id = ?',
      Number(row?.['seq']),
      id,
    )
    expect((await call(plainText)).status).toBe(403)
    expect((await call(plainText, acme.id)).status).toBe(403)
    // It was made for a team: outside one it is no platform token either.
    expect((await call(plainText, 'not-a-uuid')).actor?.roles ?? []).toEqual([])
  })

  test('a membership made before the migration gets its id when a token is first bound through it', async () => {
    const { store, exec, system, bob, acme, call, bound } = await setup(make())
    const old = await bound('old')
    await exec(
      'UPDATE team_members SET membership_id = NULL WHERE team_id = ? AND user_id = ?',
      acme.id,
      bob.id,
    )
    expect((await store.findMember(acme.id, bob.id))?.membershipId).toBeNull()
    // A membership without an id binds nothing: the old token is refused.
    expect((await call(old.plainText)).status).toBe(403)
    const fresh = await system.createToken({ userId: bob.id, name: 'fresh', teamId: acme.id })
    const given = (await store.findMember(acme.id, bob.id))?.membershipId
    expect(given).toMatch(UUID_V4)
    expect((await store.listTokens(bob.id)).find((t) => t.name === 'fresh')?.teamMembershipId).toBe(
      given,
    )
    expect((await call(fresh.plainText)).actor?.roles).toEqual(['member'])
    // A role change keeps it; the old token stays refused.
    await system.setMember({ teamId: acme.id, userId: bob.id, role: 'owner' })
    expect((await store.findMember(acme.id, bob.id))?.membershipId).toBe(given)
    expect((await call(fresh.plainText)).actor?.roles).toEqual(['owner'])
    expect((await call(old.plainText)).status).toBe(403)
  })

  test('concurrent ensureMembershipId calls on a row without an id all answer the one id stored', async () => {
    const { store, exec, bob, acme } = await setup(make())
    await exec('UPDATE team_members SET membership_id = NULL WHERE user_id = ?', bob.id)
    const ids = await Promise.all(
      Array.from({ length: 8 }, () => store.ensureMembershipId?.(acme.id, bob.id)),
    )
    const stored = (await store.findMember(acme.id, bob.id))?.membershipId
    expect(stored).toMatch(UUID_V4)
    expect(new Set(ids)).toEqual(new Set([stored]))
  })

  test('a role-change upsert gives a row without an id one, and keeps it after', async () => {
    const { store, exec, bob, acme } = await setup(make())
    await exec('UPDATE team_members SET membership_id = NULL WHERE user_id = ?', bob.id)
    await store.putMember({ teamId: acme.id, userId: bob.id, role: 'viewer' })
    const given = (await store.findMember(acme.id, bob.id))?.membershipId
    expect(given).toMatch(UUID_V4)
    await store.putMember({ teamId: acme.id, userId: bob.id, role: 'member' })
    expect((await store.findMember(acme.id, bob.id))?.membershipId).toBe(given)
  })

  test('the unique index refuses a repeated membership id (no two memberships can share one)', async () => {
    const { exec, store, ada, bob, acme } = await setup(make())
    const owner = (await store.findMember(acme.id, ada.id))?.membershipId
    await expect(
      exec(
        'UPDATE team_members SET membership_id = ? WHERE team_id = ? AND user_id = ?',
        owner,
        acme.id,
        bob.id,
      ),
    ).rejects.toThrow()
    expect((await store.findMember(acme.id, bob.id))?.membershipId).not.toBe(owner)
  })
})

describe('a store that cannot make a membership id', () => {
  test('binding is refused (membership_id_missing), never bound to nothing', async () => {
    const base = memoryAuthStore()
    // A custom store written before auth#32: no ids on its rows, no ensureMembershipId.
    const legacy: AuthStore = {
      ...base,
      findMember: async (teamId, userId) => {
        const m = await base.findMember(teamId, userId)
        return m ? { teamId: m.teamId, userId: m.userId, role: m.role } : undefined
      },
    }
    const { ensureMembershipId: _drop, ...withoutEnsure } = legacy
    const { system, bob, acme } = await setup({
      store: withoutEnsure,
      exec: async () => [],
    })
    await expect(
      system.createToken({ userId: bob.id, name: 'x', teamId: acme.id }),
    ).rejects.toMatchObject({
      code: 'validation_failed',
      issues: [{ field: 'team', code: 'membership_id_missing' }],
    })
    expect(await system.listTokens(bob.id)).toEqual([])
  })

  test('a membership that disappears while binding is refused as not a member', async () => {
    const base = memoryAuthStore()
    const store: AuthStore = {
      ...base,
      findMember: async (teamId, userId) => {
        const m = await base.findMember(teamId, userId)
        return m ? { ...m, membershipId: null } : undefined
      },
      // The member is removed by someone else while the token is being bound.
      ensureMembershipId: async (teamId, userId) => {
        await base.removeMember(teamId, userId)
        return undefined
      },
    }
    const { system, bob, acme } = await setup({ store, exec: async () => [] })
    await expect(
      system.createToken({ userId: bob.id, name: 'x', teamId: acme.id }),
    ).rejects.toMatchObject({ issues: [{ field: 'team', code: 'not_member' }] })
    expect(await system.listTokens(bob.id)).toEqual([])
  })

  test('a member whose row holds no usable id (say a hand-imported value) is unbindable, not "not a member"', async () => {
    const base = memoryAuthStore()
    const store: AuthStore = {
      ...base,
      findMember: async (teamId, userId) => {
        const m = await base.findMember(teamId, userId)
        return m ? { ...m, membershipId: null } : undefined
      },
      ensureMembershipId: async () => undefined,
    }
    const { system, bob, acme } = await setup({ store, exec: async () => [] })
    await expect(
      system.createToken({ userId: bob.id, name: 'x', teamId: acme.id }),
    ).rejects.toMatchObject({ issues: [{ field: 'team', code: 'membership_id_missing' }] })
    expect(await system.listTokens(bob.id)).toEqual([])
  })
})

describe('a schema without the auth#32 columns (auth:migration not run yet)', () => {
  const dropSqlite = (db: ReturnType<typeof sqliteWithAuthSchema>) => {
    for (const { name } of db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'team_members' AND sql LIKE '%membership_id%'",
      )
      .all() as { name: string }[])
      db.exec(`DROP INDEX "${name}"`)
    db.exec('ALTER TABLE team_members DROP COLUMN membership_id')
    db.exec('ALTER TABLE personal_access_tokens DROP COLUMN team_membership_id')
  }
  const cases: readonly [string, () => Promise<Backend & { warnings: string[] }>][] = [
    ['sqlite', async () => sqliteBackend(dropSqlite)],
    [
      'postgres',
      async () => {
        const b = postgresBackend()
        await b.client.query('ALTER TABLE team_members DROP COLUMN membership_id')
        await b.client.query('ALTER TABLE personal_access_tokens DROP COLUMN team_membership_id')
        return b
      },
    ],
  ]

  test.each(cases)(
    '%s: teams work, binding asks for the migration, one warning, unbound tokens work',
    async (_name, make) => {
      const backend = await make()
      const { store, system, bob, acme, call } = await setup(backend)
      const { warnings } = backend
      expect((await store.findMember(acme.id, bob.id))?.role).toBe('member')
      expect((await store.findMember(acme.id, bob.id))?.membershipId ?? null).toBeNull()
      await store.putMember({ teamId: acme.id, userId: bob.id, role: 'viewer' })
      expect((await store.findMember(acme.id, bob.id))?.role).toBe('viewer')
      expect(warnings.filter((w) => w.includes('membership_id'))).toHaveLength(1)
      const refused = await system.createToken({ userId: bob.id, name: 'x', teamId: acme.id }).then(
        () => undefined,
        (error: unknown) => error,
      )
      expect(isMissingMembershipColumn(refused)).toBe(true)
      expect(await system.listTokens(bob.id)).toEqual([])
      const free = await system.createToken({ userId: bob.id, name: 'free' })
      expect((await call(free.plainText)).status).toBe(200)
    },
  )
})
