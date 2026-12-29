// auth#32: a membership id that repeated another row's (forced here: `crypto.randomUUID()` never
// does in practice) can never bind one member's tokens to another membership. Every store refuses
// the write and leaves every other row exactly as it was: the unique index (SQL) or the same check
// (memory). The MySQL/MariaDB store runs the same check on real servers in
// `test/integration/mysql-identity.test.ts`.
import { describe, expect, test, vi } from 'vitest'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { memoryAuthStore } from '../../src/engine/store/memory.ts'
import { postgresAuthStore } from '../../src/engine/store/postgres.ts'
import { sqliteAuthStore } from '../../src/engine/store/sqlite.ts'
import { sqliteWithAuthSchema } from '../support/auth-schema.ts'
import { pgliteSchemaClient } from './helpers/pg.ts'

const forced = vi.hoisted(() => ({ id: undefined as string | undefined }))

vi.mock('../../src/engine/store/membership-id.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/engine/store/membership-id.ts')>()
  return { ...actual, newMembershipId: () => forced.id ?? actual.newMembershipId() }
})

const TEAM = '00000000-0000-4000-8000-0000000000a1'
const OTHER_TEAM = '00000000-0000-4000-8000-0000000000a2'
const team = (id: string, slug: string) => ({ id, name: slug, slug, personal: false, createdAt: 1 })

const STORES: readonly [string, () => AuthStore][] = [
  ['memory', () => memoryAuthStore()],
  ['sqlite', () => sqliteAuthStore(sqliteWithAuthSchema())],
  ['postgres', () => postgresAuthStore(pgliteSchemaClient())],
]

/** Run `fn` with every new membership id forced to `id`. */
async function forcing<T>(id: string, fn: () => Promise<T>): Promise<T> {
  forced.id = id
  try {
    return await fn()
  } finally {
    forced.id = undefined
  }
}

describe.each(STORES)('a repeated membership id (%s)', (_name, make) => {
  test('a new member with a repeated id is refused; the other membership is untouched', async () => {
    const s = make()
    await s.createTeam(team(TEAM, 'acme'), { teamId: TEAM, userId: 'u1', role: 'owner' })
    await s.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
    const taken = (await s.findMember(TEAM, 'u2'))?.membershipId ?? ''
    expect(taken).not.toBe('')
    await forcing(taken, async () => {
      await expect(s.putMember({ teamId: TEAM, userId: 'u3', role: 'owner' })).rejects.toThrow()
      await expect(
        s.putMember({ teamId: OTHER_TEAM, userId: 'u2', role: 'owner' }),
      ).rejects.toThrow()
    })
    expect(await s.findMember(TEAM, 'u3')).toBeUndefined()
    expect(await s.findMember(OTHER_TEAM, 'u2')).toBeUndefined()
    expect(await s.findMember(TEAM, 'u2')).toMatchObject({ role: 'member', membershipId: taken })
  })

  test('a role change never needs a new id, so it works even while ids would repeat', async () => {
    const s = make()
    await s.createTeam(team(TEAM, 'acme'), { teamId: TEAM, userId: 'u1', role: 'owner' })
    await s.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
    const owner = (await s.findMember(TEAM, 'u1'))?.membershipId ?? ''
    const member = (await s.findMember(TEAM, 'u2'))?.membershipId
    await forcing(owner, () => s.putMember({ teamId: TEAM, userId: 'u2', role: 'viewer' }))
    expect(await s.findMember(TEAM, 'u2')).toMatchObject({ role: 'viewer', membershipId: member })
  })

  test('a new team whose owner row would repeat an id creates nothing', async () => {
    const s = make()
    await s.createTeam(team(TEAM, 'acme'), { teamId: TEAM, userId: 'u1', role: 'owner' })
    const taken = (await s.findMember(TEAM, 'u1'))?.membershipId ?? ''
    const outcome = await forcing(taken, () =>
      s
        .createTeam(team(OTHER_TEAM, 'globex'), { teamId: OTHER_TEAM, userId: 'u2', role: 'owner' })
        .then(
          (created) => created,
          () => 'refused' as const,
        ),
    )
    expect(outcome === false || outcome === 'refused').toBe(true)
    expect(await s.findTeam(OTHER_TEAM)).toBeUndefined()
    expect(await s.findMember(OTHER_TEAM, 'u2')).toBeUndefined()
    expect(await s.findMember(TEAM, 'u1')).toMatchObject({ role: 'owner', membershipId: taken })
  })
})

describe.each([
  [
    'sqlite',
    () => {
      const db = sqliteWithAuthSchema()
      return {
        store: sqliteAuthStore(db),
        clear: async (userId: string) => {
          db.prepare('UPDATE team_members SET membership_id = NULL WHERE user_id = ?').run(userId)
        },
      }
    },
  ],
  [
    'postgres',
    () => {
      const client = pgliteSchemaClient()
      return {
        store: postgresAuthStore(client),
        clear: async (userId: string) => {
          await client.query('UPDATE team_members SET membership_id = NULL WHERE user_id = $1', [
            userId,
          ])
        },
      }
    },
  ],
] as const)('filling a missing id with a repeated one (%s)', (_name, make) => {
  test('ensureMembershipId is refused and the row keeps no id', async () => {
    const { store: s, clear } = make()
    await s.createTeam(team(TEAM, 'acme'), { teamId: TEAM, userId: 'u1', role: 'owner' })
    await s.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
    await clear('u2')
    const taken = (await s.findMember(TEAM, 'u1'))?.membershipId ?? ''
    await forcing(taken, async () => {
      await expect(s.ensureMembershipId?.(TEAM, 'u2')).rejects.toThrow()
    })
    expect((await s.findMember(TEAM, 'u2'))?.membershipId).toBeNull()
    expect((await s.findMember(TEAM, 'u1'))?.membershipId).toBe(taken)
  })
})
