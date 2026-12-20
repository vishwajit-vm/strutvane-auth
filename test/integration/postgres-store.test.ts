/**
 * The PostgreSQL identity store on a REAL PostgreSQL 18 server (throwaway container), where
 * connections genuinely run in parallel. PGlite (the unit suites) runs one statement at a time,
 * so the races of CONSISTENCY #117 can only be shown here.
 */
import type pg from 'pg'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { manualClock } from '../../src/engine/ports/clock.ts'
import type { AuthStore, UserRecord } from '../../src/engine/ports/store.ts'
import {
  type PostgresClient,
  pgPoolClient,
  postgresAuthStore,
  postgresCounterStore,
} from '../../src/engine/store/postgres.ts'
import { Browser, harness, PASSWORD, rejectsWith, START } from '../engine/helpers/harness.ts'
import { authSchema } from '../support/auth-schema.ts'
import { session, userWithPasskeys } from '../support/store-contract.ts'
import {
  closePool,
  createDatabase,
  ignoreForcedDrop,
  type TestDatabase,
  testPool,
} from './helpers.ts'

let db: TestDatabase
let client: PostgresClient
let store: AuthStore
const pools: pg.Pool[] = []

const user = (id: string): UserRecord => ({
  id,
  email: `${id}@acme.test`,
  name: id,
  passwordHash: null,
  emailVerifiedAt: null,
  twoFactorSecret: null,
  twoFactorConfirmedAt: null,
  twoFactorLastStep: null,
  currentTeamId: null,
  createdAt: START,
})

/** A second, independent pool on the same database: another app instance. */
function instance(): AuthStore {
  const pool = testPool({ connectionString: db.url(), max: 4 })
  pools.push(pool)
  return postgresAuthStore(pgPoolClient(pool))
}

beforeAll(async () => {
  db = await createDatabase()
  // What `node strut migrate` runs: the skeleton's users table, then auth's migrations.
  for (const statement of authSchema('postgres')) await db.admin.query(statement)
  client = pgPoolClient(db.admin)
  store = postgresAuthStore(client)
})

afterAll(async () => {
  for (const pool of pools) await closePool(pool)
  await db?.drop()
})

async function teamWithTwoAdmins(id: string): Promise<void> {
  expect(
    await store.createTeam(
      { id, name: id, slug: null, personal: false, createdAt: START },
      { teamId: id, userId: `${id}-a`, role: 'owner' },
    ),
  ).toBe(true)
  await store.putMember({ teamId: id, userId: `${id}-b`, role: 'owner' })
}

const admins = async (teamId: string) =>
  (await store.listMembers(teamId)).filter((m) => m.role === 'owner').length

describe('PostgreSQL store on a real server: races (#117)', () => {
  it('last-admin guard: a change that waits on another instance sees its commit', async () => {
    await teamWithTwoAdmins('t-lock')
    // Another instance is mid-way through demoting admin A: it holds the team lock and has
    // written, but not committed.
    const other = await db.admin.connect()
    try {
      await other.query('BEGIN')
      await other.query('SELECT 1 FROM teams WHERE id = $1 FOR UPDATE', ['t-lock'])
      await other.query(
        "UPDATE team_members SET role = 'member' WHERE team_id = $1 AND user_id = $2",
        ['t-lock', 't-lock-a'],
      )
      // Demoting B now must wait for that commit, then see that A is no longer an admin.
      const pending = instance().changeMemberRole('t-lock', 't-lock-b', 'member')
      await new Promise((r) => setTimeout(r, 200))
      await other.query('COMMIT')
      expect(await pending).toBe('last-admin')
    } finally {
      other.release()
    }
    expect(await admins('t-lock')).toBe(1)
  })

  it('last-admin guard: two instances demoting (or removing) each other never leave zero admins', async () => {
    const [one, two] = [instance(), instance()]
    for (let i = 0; i < 25; i++) {
      const id = `t-race-${i}`
      await teamWithTwoAdmins(id)
      const remove = i % 2 === 0 ? null : 'member'
      const results = await Promise.all([
        one.changeMemberRole(id, `${id}-a`, remove),
        two.changeMemberRole(id, `${id}-b`, remove),
      ])
      expect(results.sort()).toEqual(['last-admin', 'ok'])
      expect(await admins(id)).toBe(1)
    }
  })

  it('single-use records, recovery codes and invitations: of many parallel takers exactly one wins', async () => {
    const takers = Array.from({ length: 6 }, () => instance())
    await store.createUser(user('u-race'))
    await store.putOneTime({
      digest: 'race',
      purpose: 'password-reset',
      userId: 'u-race',
      payload: {},
      createdAt: START,
      expiresAt: START + 1,
    })
    const consumed = await Promise.all(
      takers.map((s) => s.consumeOneTime('race', 'password-reset')),
    )
    expect(consumed.filter((r) => r !== undefined)).toHaveLength(1)

    await store.replaceRecoveryCodes('u-race', ['c1', 'c2'])
    const codes = await Promise.all(takers.map((s) => s.consumeRecoveryCode('u-race', 'c1')))
    expect(codes.filter(Boolean)).toHaveLength(1)
    expect(await store.countRecoveryCodes('u-race')).toBe(1)

    await store.createTeam(
      { id: 't-inv', name: 'Inv', slug: 'inv', personal: false, createdAt: START },
      { teamId: 't-inv', userId: 'u-race', role: 'owner' },
    )
    await store.addInvitation({
      id: 'inv-1',
      teamId: 't-inv',
      email: 'x@acme.test',
      role: 'member',
      digest: 'inv-digest',
      invitedBy: 'u-race',
      createdAt: START,
      expiresAt: START + 1,
    })
    const invitations = await Promise.all(takers.map((s) => s.consumeInvitation('inv-1')))
    expect(invitations.filter((r) => r !== undefined)).toHaveLength(1)
  })

  it('TOTP steps and passkey counters move once under parallel use (replay and clone detection)', async () => {
    const takers = Array.from({ length: 6 }, () => instance())
    const totpUser = (await store.createUser(user('u-totp')))?.id ?? ''
    const steps = await Promise.all(takers.map((s) => s.advanceTotpStep(totpUser, 100)))
    expect(steps.filter(Boolean)).toHaveLength(1)
    await store.addPasskey({
      id: 'pk',
      userId: 'u-totp',
      name: 'key',
      credentialId: 'cred',
      publicKey: 'pub',
      counter: 5,
      transports: ['usb'],
      backedUp: false,
      createdAt: START,
      lastUsedAt: null,
    })
    const moved = await Promise.all(
      takers.map((s) =>
        s.advancePasskeyCounter('pk', 5, { counter: 6, lastUsedAt: START, backedUp: true }),
      ),
    )
    expect(moved.filter(Boolean)).toHaveLength(1)
    expect((await store.findPasskeyByCredentialId('cred'))?.counter).toBe(6)
  })

  it('counters are shared and atomic across instances', async () => {
    const clock = manualClock(START)
    const counters = Array.from({ length: 4 }, () => {
      const pool = testPool({ connectionString: db.url(), max: 4 })
      pools.push(pool)
      return postgresCounterStore(pgPoolClient(pool), clock)
    })
    const values = await Promise.all(
      Array.from({ length: 40 }, (_, i) => counters[i % 4]?.increment('shared', 60_000)),
    )
    expect(new Set(values).size).toBe(40)
    expect(Math.max(...values.map((v) => v ?? 0))).toBe(40)
  })
})

describe('PostgreSQL store on a real server: keep a way to sign in (auth#35)', () => {
  const BOTH = ['password', 'passkey'] as const

  it('a removal that waits on another instance sees its commit (the users row lock)', async () => {
    const userId = await userWithPasskeys(store, 'lock@acme.test', 2, false, 'lock')
    // Another instance is mid-way through removing passkey 1: it holds the user's lock and has
    // deleted, but not committed.
    const other = await db.admin.connect()
    try {
      await other.query('BEGIN')
      await other.query('SELECT 1 FROM users WHERE id = $1 FOR UPDATE', [userId])
      await other.query('DELETE FROM passkeys WHERE id = $1', ['lock-1'])
      const pending = instance().deletePasskeyKeepingSignIn(userId, 'lock-2', BOTH)
      await new Promise((r) => setTimeout(r, 200))
      await other.query('COMMIT')
      // Passkey 2 is now the last way in: refused, and it stays.
      expect(await pending).toBe('last-sign-in-method')
    } finally {
      other.release()
    }
    expect((await store.listPasskeys(userId)).map((p) => p.id)).toEqual(['lock-2'])
  })

  it('race: two instances removing the last two passkeys at once never leave zero', async () => {
    const [one, two] = [instance(), instance()]
    for (let i = 0; i < 25; i++) {
      const userId = await userWithPasskeys(store, `race${i}@acme.test`, 2, false, `race${i}`)
      const results = await Promise.all([
        one.deletePasskeyKeepingSignIn(userId, `race${i}-1`, BOTH),
        two.deletePasskeyKeepingSignIn(userId, `race${i}-2`, BOTH),
      ])
      expect([...results].sort()).toEqual(['last-sign-in-method', 'ok'])
      expect(await store.listPasskeys(userId)).toHaveLength(1)
    }
  })

  it('race: six instances removing six passkeys of one passwordless user leave exactly one', async () => {
    const takers = Array.from({ length: 6 }, () => instance())
    const userId = await userWithPasskeys(store, 'six@acme.test', 6, false, 'six')
    const results = await Promise.all(
      takers.map((s, i) => s.deletePasskeyKeepingSignIn(userId, `six-${i + 1}`, BOTH)),
    )
    expect(results.filter((r) => r === 'ok')).toHaveLength(5)
    expect(results.filter((r) => r === 'last-sign-in-method')).toHaveLength(1)
    expect(await store.listPasskeys(userId)).toHaveLength(1)
  })
})

describe('PostgreSQL store on a real server: unknown session methods (auth#36)', () => {
  it("a session row with a newer method reads as 'unknown' with one warning", async () => {
    const warnings: unknown[] = []
    const reader = postgresAuthStore(client, { logger: { warn: (_m, c) => void warnings.push(c) } })
    await store.createSession(session('it-social', 'u-36', 'social'))
    expect((await reader.findSession('it-social'))?.method).toBe('unknown')
    expect((await reader.listUserSessions('u-36')).map((x) => x.method)).toEqual(['unknown'])
    expect(warnings).toEqual([
      { store: 'postgres', column: 'auth_sessions.method', value: 'social' },
    ])
  })
})

describe('PostgreSQL store on a real server: failure handling', () => {
  it('a failed transaction rolls back and returns its connection to the pool', async () => {
    const pool = testPool({ connectionString: db.url(), max: 1 })
    pools.push(pool)
    const tx = pgPoolClient(pool)
    await expect(
      tx.transaction(async (t) => {
        await t.query(
          "INSERT INTO teams (id, name, personal, created_at) VALUES ('rb', 'x', false, 1)",
        )
        throw new Error('boom')
      }),
    ).rejects.toThrow('boom')
    expect((await tx.query("SELECT 1 FROM teams WHERE id = 'rb'")).rows).toHaveLength(0)
    // With max: 1, a leaked client would make this wait forever.
    expect((await tx.query('SELECT 1 AS ok')).rows).toEqual([{ ok: 1 }])
    expect(pool.totalCount).toBe(1)
  })

  it('a database that is down fails the call (closed), never a silent success', async () => {
    const pool = testPool({
      connectionString: 'postgres://nobody:wrong@127.0.0.1:1/none',
      connectionTimeoutMillis: 2000,
    })
    pools.push(pool)
    const down = postgresAuthStore(pgPoolClient(pool))
    await expect(down.findUserByEmail('a@acme.test')).rejects.toThrow()
    await expect(down.consumeOneTime('d', 'email-link')).rejects.toThrow()
  })
})

describe('the engine end to end on a real server', () => {
  it('signs up, signs in, rotates sessions and limits across instances', async () => {
    const pool = testPool({ connectionString: db.url(), max: 4 })
    pools.push(pool)
    const shared = pgPoolClient(pool)
    const clock = manualClock(START)
    const one = harness({ pg: shared, clock, config: { features: { registration: true } } })
    const two = harness({ pg: shared, clock, config: { features: { registration: true } } })
    const b = new Browser()
    await one.auth.passwords.register(b.req, {
      name: 'Ada',
      email: 'ada@e2e.test',
      password: PASSWORD,
    })
    const first = b.get('strutvane_session')
    expect(first).toBeDefined()
    // The other instance sees the same session…
    expect((await two.auth.state(b.req))?.user.email).toBe('ada@e2e.test')
    // …and a fresh sign-in there issues a new one and revokes the presented one.
    const result = await two.auth.passwords.login(b.req, {
      email: 'ada@e2e.test',
      password: PASSWORD,
    })
    expect(result.status).toBe('signed-in')
    expect(b.get('strutvane_session')).not.toBe(first)
    const stolen = new Browser()
    stolen.jar.set('strutvane_session', first ?? '')
    expect(await one.auth.state(stolen.req)).toBeNull()
    // Raw session ids never reach the table: only keyed digests.
    const raw = await pool.query('SELECT id FROM auth_sessions')
    expect(raw.rows.map((r: { id: string }) => r.id)).not.toContain(b.get('strutvane_session'))
    await rejectsWith(
      () =>
        one.auth.passwords.login(new Browser().req, {
          email: 'ada@e2e.test',
          password: 'wrong wrong!',
        }),
      'invalid_credentials',
    )
    await one.auth.idle()
    await two.auth.idle()
  })
})

describe('test pools (helpers): nothing of ours is open when a database is dropped', () => {
  // CI 2026-12-20: `pool.end()` resolved before its idle clients' sockets closed, the forced drop
  // terminated them (57P01), and pools without an `error` listener crashed the run.
  it('after closePool, a forced drop of the database reaches no client of the pool', async () => {
    const scratch = await createDatabase()
    const errors: Error[] = []
    try {
      const pool = testPool({ connectionString: scratch.url(), max: 3 })
      pool.on('error', (error) => void errors.push(error))
      const clients = await Promise.all([pool.connect(), pool.connect(), pool.connect()])
      for (const c of clients) c.release()
      expect(pool.idleCount).toBe(3)
      await closePool(pool)
      expect(pool.totalCount).toBe(0)
      await closePool(pool) // twice is safe
    } finally {
      // Terminates whatever is still connected to it (57P01).
      await scratch.drop()
    }
    // Give a late termination message time to arrive: there must be none.
    await new Promise((resolve) => setTimeout(resolve, 100))
    expect(errors).toEqual([])
  })

  it('ignoreForcedDrop ignores only the forced-drop termination', () => {
    expect(() =>
      ignoreForcedDrop(Object.assign(new Error('terminated'), { code: '57P01' })),
    ).not.toThrow()
    expect(() => ignoreForcedDrop(Object.assign(new Error('other'), { code: '08006' }))).toThrow(
      'other',
    )
  })
})
