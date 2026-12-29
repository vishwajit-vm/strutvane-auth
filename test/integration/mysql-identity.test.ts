/**
 * Persistent sign-in on real MySQL 8.4 and MariaDB 11.4 servers (acceptance 2026-12-13 N-03).
 *
 * Regression: MySQL is the installer's default database, yet auth had no store for it and kept
 * accounts in memory with only a warning, so nobody could sign in, even in production. Here:
 * - the same store contract as memory, SQLite and PostgreSQL, on the tables the app's migrations
 *   create (the skeleton's users migration plus auth's, run by the framework's migrator);
 * - the atomic operations under truly parallel connections (single use, the last-owner guard,
 *   counters), which only a real server shows;
 * - auth#38: a guard InnoDB picks as a deadlock victim is retried as a whole transaction, on a
 *   one-connection pool (a connection not released would hang the retry), and decides from the
 *   rows the other transaction left; inside an app transaction it is not retried;
 * - auth#40: every other store transaction (single-use takes, role and recovery-code replacement,
 *   team creation, role renames, counter increments) picked as a deadlock victim the same way is
 *   retried, with the other writer rolling back and committing, and decides from what it left; the
 *   credentials epoch (one row lock, never a victim on its own) rises once per call;
 * - `createAppIdentity` from the skeleton's flat config/database.ts, with the password only in the
 *   environment the app booted with (not in `process.env`, N-02): a persistent store, a sign-in,
 *   and a second instance that sees the account; never an in-memory fallback.
 *
 * Each server is a throwaway container with a unique name, bound to 127.0.0.1 on a random port and
 * removed afterwards (also on failure). No Docker files are written (ADR-0006).
 */
import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { rmSync } from 'node:fs'
import {
  Connection,
  connectMysqlFamily,
  replayInSandbox,
  runMigrations,
  sql,
} from '@strutvane/framework/database'
import mysql from 'mysql2/promise'
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest'
import { manualClock } from '../../src/engine/ports/clock.ts'
import {
  type MysqlConnectionLike,
  mysqlAuthStore,
  mysqlCounterStore,
} from '../../src/engine/store/mysql.ts'
import { createAppIdentity } from '../../src/identity/app-identity.ts'
import { Browser, PASSWORD, START } from '../engine/helpers/harness.ts'
import { appMigrationsFolder } from '../support/compile-auth-schema.ts'
import { containerLabels, removeContainerSync, trackContainer } from '../support/docker-hygiene.ts'
import {
  removeKeeping,
  session,
  storeContract,
  userWithPasskeys,
} from '../support/store-contract.ts'

/** auth#32: lets a test force the next membership ids (a repeat that randomUUID never makes). */
const forced = vi.hoisted(() => ({ id: undefined as string | undefined }))

vi.mock('../../src/engine/store/membership-id.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/engine/store/membership-id.ts')>()
  return { ...actual, newMembershipId: () => forced.id ?? actual.newMembershipId() }
})

const APP_KEY = `base64:${Buffer.alloc(32, 5).toString('base64')}`

/** Every table the store writes, children first (user_roles references users). */
const TABLES = [
  'user_roles',
  'auth_sessions',
  'auth_one_time_tokens',
  'two_factor_recovery_codes',
  'passkeys',
  'personal_access_tokens',
  'team_members',
  'team_invitations',
  'teams',
  'auth_counters',
  'users',
] as const

function docker(...args: string[]): string {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

async function waitForServer(uri: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs
  let last: unknown
  while (Date.now() < deadline) {
    try {
      const c = await mysql.createConnection({ uri })
      await c.query('SELECT 1')
      await c.end()
      return
    } catch (error) {
      last = error
      await new Promise((r) => setTimeout(r, 1000))
    }
  }
  throw new Error(`the server did not become ready: ${String(last)}`)
}

/** A framework connection that counts the transactions the store opens on it. */
function counting(c: Connection): { readonly conn: MysqlConnectionLike; attempts(): number } {
  let attempts = 0
  const conn: MysqlConnectionLike = {
    grammar: c.grammar,
    run: c.run.bind(c),
    inTransaction: () => c.inTransaction(),
    transaction: <T>(fn: () => Promise<T>, options?: Parameters<Connection['transaction']>[1]) => {
      attempts++
      return c.transaction(fn, options)
    },
  }
  return { conn, attempts: () => attempts }
}

/** A promise's outcome, observed at once (so a rejection is never reported as unhandled). */
function settle<T>(p: Promise<T>): Promise<{ value?: T; error?: unknown }> {
  return p.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  )
}

const ENGINES = [
  {
    label: 'MySQL 8.4',
    image: 'mysql:8.4',
    connection: 'mysql',
    env: 'MYSQL_ROOT_PASSWORD',
    db: 'MYSQL_DATABASE',
  },
  {
    label: 'MariaDB 11.4',
    image: 'mariadb:11.4',
    connection: 'mariadb',
    env: 'MARIADB_ROOT_PASSWORD',
    db: 'MARIADB_DATABASE',
  },
] as const

describe.each(ENGINES)('persistent sign-in on $label', (engine) => {
  const name = `sv-auth-it-id-${engine.image.split(':')[0]}-${randomBytes(4).toString('hex')}`
  const server = { uri: '', port: '', password: '' }
  const connections: Connection[] = []
  let db: Connection
  let untrack = (): void => undefined
  /** Remove the container and its volumes (`docker rm -fv`); never fails. */
  const remove = (): void => {
    removeContainerSync(name)
    untrack()
  }
  const open = async (): Promise<Connection> => {
    const c = new Connection(await connectMysqlFamily({ uri: server.uri }))
    connections.push(c)
    return c
  }
  const wipe = async (): Promise<void> => {
    for (const table of TABLES) await db.run(sql`DELETE FROM ${sql.id(table)}`)
  }
  /** The skeleton's flat config/database.ts as the framework builds it: no password in it. */
  const section = (database = 'app') => ({
    default: engine.connection,
    host: '127.0.0.1',
    port: server.port,
    database,
    username: 'root',
  })
  const base = {
    appUrl: 'http://localhost:3000',
    appKey: APP_KEY,
    environment: 'local',
    logger: { warn: () => undefined, error: () => undefined },
    deliverPasswordReset: async () => undefined,
  }

  beforeAll(async () => {
    server.password = randomBytes(12).toString('hex')
    // Tracked before `docker run`: a run that times out half-way may still have created it.
    untrack = trackContainer(name)
    docker(
      'run',
      '--rm',
      '-d',
      '--name',
      name,
      ...containerLabels(),
      '-e',
      `${engine.env}=${server.password}`,
      '-e',
      `${engine.db}=app`,
      '-p',
      '127.0.0.1::3306',
      engine.image,
    )
    try {
      server.port = docker('port', name, '3306/tcp').split('\n')[0]?.split(':').pop() ?? ''
      if (!server.port) throw new Error('could not read the mapped port')
      server.uri = `mysql://root:${server.password}@127.0.0.1:${server.port}/app` // trufflehog:ignore
      await waitForServer(server.uri, 150_000)
      // The schema as an app gets it: the skeleton's users migration, then auth's migrations.
      const dir = appMigrationsFolder()
      try {
        const replay = await replayInSandbox(dir, { timeoutMs: 120_000 })
        await runMigrations(await open(), replay)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
      db = await open()
    } catch (error) {
      remove()
      throw error
    }
  }, 240_000)

  afterAll(async () => {
    for (const c of connections) await c.close().catch(() => undefined)
    remove()
  })

  describe('store contract', () => {
    storeContract(async () => {
      await wipe()
      return mysqlAuthStore(db)
    })
  })

  describe('auth#32: membership ids on the real server', () => {
    const TEAM = '00000000-0000-4000-8000-0000000000b1'
    const OTHER = '00000000-0000-4000-8000-0000000000b2'
    const team = (id: string) => ({ id, name: id, slug: null, personal: false, createdAt: 1 })
    const idOf = async (store: ReturnType<typeof mysqlAuthStore>, userId: string) =>
      (await store.findMember(TEAM, userId))?.membershipId

    test('a repeated id is refused (never ON DUPLICATE KEY on another row); other rows untouched', async () => {
      await wipe()
      const store = mysqlAuthStore(db)
      await store.createTeam(team(TEAM), { teamId: TEAM, userId: 'u1', role: 'owner' })
      await store.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
      const taken = (await idOf(store, 'u2')) ?? ''
      expect(taken).toMatch(/^[0-9a-f-]{36}$/)
      forced.id = taken
      try {
        await expect(
          store.putMember({ teamId: TEAM, userId: 'u3', role: 'owner' }),
        ).rejects.toThrow()
        // Not "id or slug taken" (false): a repeated membership id is an error, as on every store.
        await expect(
          store.createTeam(team(OTHER), { teamId: OTHER, userId: 'u4', role: 'owner' }),
        ).rejects.toThrow(/membership_id/)
        // A role change needs no new id: it works.
        await store.putMember({ teamId: TEAM, userId: 'u2', role: 'viewer' })
      } finally {
        forced.id = undefined
      }
      expect(await store.findMember(TEAM, 'u3')).toBeUndefined()
      expect(await store.findTeam(OTHER)).toBeUndefined()
      expect(await store.findMember(TEAM, 'u2')).toMatchObject({
        role: 'viewer',
        membershipId: taken,
      })
      expect((await store.findMember(TEAM, 'u1'))?.role).toBe('owner')
    })

    test('the same row key re-created for the same pair still gets a new id (a reused counter binds nothing)', async () => {
      await wipe()
      const store = mysqlAuthStore(db)
      await store.createTeam(team(TEAM), { teamId: TEAM, userId: 'u1', role: 'owner' })
      await store.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
      const before = await store.findMember(TEAM, 'u2')
      await db.run(sql`DELETE FROM ${sql.id('team_members')} WHERE ${sql.id('user_id')} = ${'u2'}`)
      await db.run(
        sql`INSERT INTO ${sql.id('team_members')} (${sql.id('seq')}, ${sql.id('team_id')}, ${sql.id('user_id')}, ${sql.id('role')})
            VALUES (${before?.seq ?? 0}, ${TEAM}, ${'u2'}, ${'member'})`,
      )
      const after = await store.findMember(TEAM, 'u2')
      expect(after?.seq).toBe(before?.seq)
      expect(after?.membershipId).toBeNull()
      const given = await store.ensureMembershipId?.(TEAM, 'u2')
      expect(given).toMatch(/^[0-9a-f-]{36}$/)
      expect(given).not.toBe(before?.membershipId)
    })

    test('parallel ensureMembershipId on six connections all answer the one id stored', async () => {
      await wipe()
      const store = mysqlAuthStore(db)
      await store.createTeam(team(TEAM), { teamId: TEAM, userId: 'u1', role: 'owner' })
      await store.putMember({ teamId: TEAM, userId: 'u2', role: 'member' })
      await db.run(
        sql`UPDATE ${sql.id('team_members')} SET ${sql.id('membership_id')} = NULL WHERE ${sql.id('user_id')} = ${'u2'}`,
      )
      const stores = (await Promise.all(Array.from({ length: 6 }, () => open()))).map((c) =>
        mysqlAuthStore(c),
      )
      const ids = await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          stores[i % stores.length]?.ensureMembershipId?.(TEAM, 'u2'),
        ),
      )
      const stored = await idOf(store, 'u2')
      expect(stored).toMatch(/^[0-9a-f-]{36}$/)
      expect(new Set(ids)).toEqual(new Set([stored]))
    })

    test('parallel first inserts of one member on six connections leave one row with one id', async () => {
      await wipe()
      const store = mysqlAuthStore(db)
      await store.createTeam(team(TEAM), { teamId: TEAM, userId: 'u1', role: 'owner' })
      const stores = (await Promise.all(Array.from({ length: 6 }, () => open()))).map((c) =>
        mysqlAuthStore(c),
      )
      await Promise.all(
        stores.map((s, i) => s.putMember({ teamId: TEAM, userId: 'u2', role: `r${i}` })),
      )
      const rows = (await store.listMembers(TEAM)).filter((m) => m.userId === 'u2')
      expect(rows).toHaveLength(1)
      expect(rows[0]?.membershipId).toMatch(/^[0-9a-f-]{36}$/)
    })
  })

  test('single use, the last-owner guard and counters hold under parallel connections', async () => {
    await wipe()
    const instances = await Promise.all(Array.from({ length: 6 }, () => open()))
    const stores = instances.map((c) => mysqlAuthStore(c))
    await stores[0]?.putOneTime({
      digest: 'race',
      purpose: 'password-reset',
      userId: 'u1',
      payload: {},
      createdAt: 1,
      expiresAt: 2,
    })
    const taken = await Promise.all(stores.map((s) => s.consumeOneTime('race', 'password-reset')))
    expect(taken.filter((r) => r !== undefined)).toHaveLength(1)

    // Two owners demote each other at the same moment: exactly one may succeed (#117).
    await stores[0]?.createTeam(
      { id: 'tm', name: 'T', slug: null, personal: false, createdAt: 1 },
      { teamId: 'tm', userId: 'u1', role: 'owner' },
    )
    await stores[0]?.putMember({ teamId: 'tm', userId: 'u2', role: 'owner' })
    const results = await Promise.all([
      stores[1]?.changeMemberRole('tm', 'u1', 'member'),
      stores[2]?.changeMemberRole('tm', 'u2', 'member'),
    ])
    expect(results.filter((r) => r === 'ok')).toHaveLength(1)
    expect(results.filter((r) => r === 'last-admin')).toHaveLength(1)
    expect((await stores[0]?.listMembers('tm'))?.filter((m) => m.role === 'owner')).toHaveLength(1)

    // Every parallel increment counts once: an attacker spreading attempts gains nothing.
    const clock = manualClock(START)
    const counters = instances.map((c) => mysqlCounterStore(c, clock))
    const values = await Promise.all(
      Array.from({ length: 24 }, (_, i) => counters[i % counters.length]?.increment('k', 60_000)),
    )
    expect([...values].sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual(
      Array.from({ length: 24 }, (_, i) => i + 1),
    )
    expect(await counters[0]?.get('k')).toBe(24)
    clock.advance(60_000)
    expect(await counters[0]?.get('k')).toBeUndefined()
    expect(await counters[1]?.increment('k', 60_000)).toBe(1)
    await counters[0]?.set('k', 7, 1_000)
    expect(await counters[2]?.get('k')).toBe(7)
    await counters[0]?.delete('k')
    expect(await counters[2]?.get('k')).toBeUndefined()
  })

  test("auth#35: parallel removals of one passwordless user's passkeys always leave one", async () => {
    await wipe()
    const instances = await Promise.all(Array.from({ length: 6 }, () => open()))
    const stores = instances.map((c) => mysqlAuthStore(c))
    const BOTH = ['password', 'passkey'] as const
    for (let i = 0; i < 10; i++) {
      const userId = await userWithPasskeys(
        mysqlAuthStore(db),
        `r${i}@acme.test`,
        2,
        false,
        `r${i}`,
      )
      const results = await Promise.all([
        removeKeeping(stores[i % 6] ?? mysqlAuthStore(db))(userId, `r${i}-1`, BOTH),
        removeKeeping(stores[(i + 1) % 6] ?? mysqlAuthStore(db))(userId, `r${i}-2`, BOTH),
      ])
      expect([...results].sort()).toEqual(['last-sign-in-method', 'ok'])
      expect(await mysqlAuthStore(db).listPasskeys(userId)).toHaveLength(1)
    }
    const userId = await userWithPasskeys(mysqlAuthStore(db), 'six@acme.test', 6, false, 'six')
    const results = await Promise.all(
      stores.map((s, i) => removeKeeping(s)(userId, `six-${i + 1}`, BOTH)),
    )
    expect(results.filter((r) => r === 'ok')).toHaveLength(5)
    expect(await mysqlAuthStore(db).listPasskeys(userId)).toHaveLength(1)
  })

  /**
   * auth#38: make InnoDB pick a guard as the deadlock victim, deterministically. The guards lock
   * in one order among themselves, so the cycle comes from `other`, a writer that holds a row the
   * guard needs next and then asks for a row the guard already holds. `other` has written rows
   * first, so it is the heavier transaction and InnoDB rolls the guard back (1213).
   */
  const rawConnection = () => mysql.createConnection({ uri: server.uri })
  const heavyTransaction = async (other: mysql.Connection, tag: string): Promise<void> => {
    await other.query('START TRANSACTION')
    for (let i = 0; i < 40; i++)
      await other.query('INSERT INTO auth_counters (`key`, value, expires_at) VALUES (?, 1, 0)', [
        `${tag}-${i}`,
      ])
  }
  /**
   * Wait until a transaction waits for a row lock (the guard, blocked on the row `other` holds).
   * Polled every 250 ms on purpose: InnoDB refreshes `INNODB_TRX` only when it was last read more
   * than 0.1 s ago, so faster polling keeps reading the first, stale snapshot.
   */
  const waitForLockWait = async (
    pending: Promise<{ value?: unknown; error?: unknown }>,
  ): Promise<void> => {
    let settled = 'still running'
    void pending.then((o) => {
      settled = o.error === undefined ? `answered ${String(o.value)}` : `failed: ${String(o.error)}`
    })
    const deadline = Date.now() + 20_000
    while (Date.now() < deadline && settled === 'still running') {
      await new Promise((r) => setTimeout(r, 250))
      const row = await db.run(
        sql`SELECT COUNT(*) AS ${sql.id('n')} FROM information_schema.INNODB_TRX WHERE trx_state = ${'LOCK WAIT'}`,
      )
      if (Number(row.rows[0]?.['n']) > 0) return
    }
    throw new Error(`the guard never waited for the row lock (guard ${settled})`)
  }
  /** A pool of ONE connection: an attempt that kept its connection would make the retry hang. */
  const openSingle = async (): Promise<Connection> => {
    const c = new Connection(await connectMysqlFamily({ uri: server.uri, connectionLimit: 1 }))
    connections.push(c)
    return c
  }

  test('auth#38: a last-owner change picked as a deadlock victim is retried and decides from the new rows', async () => {
    await wipe()
    const single = await openSingle()
    for (const end of ['ROLLBACK', 'COMMIT'] as const) {
      const team = `dl-${end.toLowerCase()}`
      await mysqlAuthStore(db).createTeam(
        { id: team, name: 'T', slug: null, personal: false, createdAt: 1 },
        { teamId: team, userId: 'u1', role: 'owner' },
      )
      await mysqlAuthStore(db).putMember({ teamId: team, userId: 'u2', role: 'owner' })
      const { conn, attempts } = counting(single)
      const other = await rawConnection()
      let guard: ReturnType<typeof settle<'ok' | 'not-found' | 'last-admin'>>
      try {
        await heavyTransaction(other, team)
        const lockMember = (userId: string) =>
          other.query(
            'SELECT role FROM team_members WHERE team_id = ? AND user_id = ? FOR UPDATE',
            [team, userId],
          )
        await lockMember('u2')
        // The guard locks u1, then waits for u2.
        guard = settle(mysqlAuthStore(conn).changeMemberRole(team, 'u1', 'member'))
        await waitForLockWait(guard)
        // Closes the cycle: InnoDB rolls the (lighter) guard back, and this lock is granted.
        await lockMember('u1')
        if (end === 'COMMIT')
          await other.query(
            "UPDATE team_members SET role = 'member' WHERE team_id = ? AND user_id = ?",
            [team, 'u2'],
          )
        await other.query(end)
      } finally {
        await other.end()
      }
      const outcome = await guard
      expect(outcome.error).toBeUndefined()
      // Rolled back: the retry demotes u1 (u2 is still an owner). Committed: u2 was demoted in the
      // meantime, so the retry sees u1 as the last owner and refuses.
      expect(outcome.value).toBe(end === 'COMMIT' ? 'last-admin' : 'ok')
      expect(attempts()).toBe(2)
      const owners = (await mysqlAuthStore(db).listMembers(team)).filter((m) => m.role === 'owner')
      expect(owners.map((m) => m.userId)).toEqual([end === 'COMMIT' ? 'u1' : 'u2'])
    }
  })

  test('auth#38: a passkey removal picked as a deadlock victim is retried and keeps a way in', async () => {
    await wipe()
    const single = await openSingle()
    const BOTH = ['password', 'passkey'] as const
    for (const end of ['ROLLBACK', 'COMMIT'] as const) {
      const prefix = `dl-${end.toLowerCase()}`
      const userId = await userWithPasskeys(
        mysqlAuthStore(db),
        `${prefix}@acme.test`,
        2,
        false,
        prefix,
      )
      const { conn, attempts } = counting(single)
      const other = await rawConnection()
      let guard: ReturnType<typeof settle<string>>
      try {
        await heavyTransaction(other, prefix)
        await other.query("UPDATE passkeys SET name = 'held' WHERE id = ?", [`${prefix}-2`])
        // The guard locks the users row and passkey 1, then waits for passkey 2.
        guard = settle(removeKeeping(mysqlAuthStore(conn))(userId, `${prefix}-1`, BOTH))
        await waitForLockWait(guard)
        // Closes the cycle: InnoDB rolls the (lighter) guard back, and this lock is granted.
        await other.query('SELECT id FROM users WHERE id = ? FOR UPDATE', [Number(userId)])
        if (end === 'COMMIT')
          await other.query('DELETE FROM passkeys WHERE id = ?', [`${prefix}-2`])
        await other.query(end)
      } finally {
        await other.end()
      }
      const outcome = await guard
      expect(outcome.error).toBeUndefined()
      // Rolled back: passkey 2 stays, so passkey 1 may go. Committed: passkey 2 went meanwhile,
      // so passkey 1 is the last way in and stays.
      expect(outcome.value).toBe(end === 'COMMIT' ? 'last-sign-in-method' : 'ok')
      expect(attempts()).toBe(2)
      const left = await mysqlAuthStore(db).listPasskeys(userId)
      expect(left.map((p) => p.id)).toEqual([end === 'COMMIT' ? `${prefix}-1` : `${prefix}-2`])
    }
  })

  test('auth#38: inside an app transaction a deadlocked guard is not retried; nothing changes', async () => {
    await wipe()
    const single = await openSingle()
    const team = 'dl-app'
    await mysqlAuthStore(db).createTeam(
      { id: team, name: 'Before', slug: null, personal: false, createdAt: 1 },
      { teamId: team, userId: 'u1', role: 'owner' },
    )
    await mysqlAuthStore(db).putMember({ teamId: team, userId: 'u2', role: 'owner' })
    const { conn, attempts } = counting(single)
    const other = await rawConnection()
    let app: ReturnType<typeof settle<string>>
    try {
      await heavyTransaction(other, team)
      await other.query(
        'SELECT role FROM team_members WHERE team_id = ? AND user_id = ? FOR UPDATE',
        [team, 'u2'],
      )
      // The app's own transaction: some work, then the guard (which should not be called here).
      app = settle(
        single.transaction(async () => {
          await single.run(
            sql`UPDATE ${sql.id('teams')} SET ${sql.id('name')} = ${'After'} WHERE ${sql.id('id')} = ${team}`,
          )
          return mysqlAuthStore(conn).changeMemberRole(team, 'u1', 'member')
        }),
      )
      await waitForLockWait(app)
      await other.query(
        'SELECT role FROM team_members WHERE team_id = ? AND user_id = ? FOR UPDATE',
        [team, 'u1'],
      )
      await other.query('ROLLBACK')
    } finally {
      await other.end()
    }
    const outcome = await app
    // The server rolled the whole app transaction back: the guard ran once and the error went up.
    expect(outcome.error).toBeInstanceOf(Error)
    expect(attempts()).toBe(1)
    // Which error surfaces: today the framework's ROLLBACK TO SAVEPOINT fails after the deadlock
    // (the savepoint went with the transaction), so the app sees ER_SP_DOES_NOT_EXIST (1305), not
    // the deadlock (framework#65:
    // https://github.com/vishwajit-vm/strutvane-framework/issues/65). Once that is fixed it will be
    // ER_LOCK_DEADLOCK (1213); either way the app must retry its whole transaction.
    const surfaced = {
      code: Reflect.get(Object(outcome.error), 'code'),
      errno: Reflect.get(Object(outcome.error), 'errno'),
    }
    expect([
      { code: 'ER_SP_DOES_NOT_EXIST', errno: 1305 },
      { code: 'ER_LOCK_DEADLOCK', errno: 1213 },
    ]).toContainEqual(surfaced)
    // No partial write was committed: not the app's own update before the guard, not the guard's.
    expect((await mysqlAuthStore(db).findTeam(team))?.name).toBe('Before')
    const members = await mysqlAuthStore(db).listMembers(team)
    expect(members.map((m) => [m.userId, m.role]).sort()).toEqual([
      ['u1', 'owner'],
      ['u2', 'owner'],
    ])
    // The one pooled connection came back: the same guard now runs (and owns its transaction).
    expect(await mysqlAuthStore(single).changeMemberRole(team, 'u1', 'member')).toBe('ok')
  })

  /**
   * auth#40: the store's other transactions, each picked as a deadlock victim the same way, with
   * `other` ending in ROLLBACK and in COMMIT. `hold` (after the heavy writes) takes what the store
   * will wait for, `start` calls the store, `close` asks for a lock the store already holds, and
   * `commit` changes rows before a COMMIT. Returns the store's outcome and its transaction count.
   *
   * A one-row transaction (a take, a counter) still holds two locks one after the other: it finds
   * the row through a unique secondary index (locked first), then locks the row itself (the
   * clustered `seq` record). So `other` holds the row by `seq`, the store locks the index entry and
   * waits for the row, and `other` closes the cycle by asking for the index entry.
   */
  const forcedDeadlock = async <T>(
    tag: string,
    end: 'ROLLBACK' | 'COMMIT',
    steps: {
      readonly hold: (other: mysql.Connection) => Promise<unknown>
      readonly start: (conn: MysqlConnectionLike) => Promise<T>
      readonly close: (other: mysql.Connection) => Promise<unknown>
      readonly commit?: (other: mysql.Connection) => Promise<unknown>
    },
  ): Promise<{ readonly outcome: { value?: T; error?: unknown }; readonly attempts: number }> => {
    const { conn, attempts } = counting(await openSingle())
    const other = await rawConnection()
    let pending: ReturnType<typeof settle<T>>
    try {
      await heavyTransaction(other, `${tag}-${end.toLowerCase()}`)
      await steps.hold(other)
      pending = settle(steps.start(conn))
      await waitForLockWait(pending)
      // Closes the cycle: InnoDB rolls the (lighter) store transaction back; this one goes on.
      await steps.close(other)
      if (end === 'COMMIT') await steps.commit?.(other)
      await other.query(end)
    } finally {
      await other.end()
    }
    const outcome = await pending
    return { outcome, attempts: attempts() }
  }
  const ENDS = ['ROLLBACK', 'COMMIT'] as const
  /** A row's clustered key (`seq`), read without a lock. */
  const seqOf = async (table: string, column: string, value: string): Promise<number> => {
    const row = await db.run(
      sql`SELECT ${sql.id('seq')} FROM ${sql.id(table)} WHERE ${sql.id(column)} = ${value}`,
    )
    const seq = Number(row.rows[0]?.['seq'])
    if (!Number.isInteger(seq)) throw new Error(`no ${table} row with ${column} = ${value}`)
    return seq
  }

  test('auth#40: a single-use take picked as a deadlock victim is retried; the secret goes out at most once', async () => {
    for (const end of ENDS) {
      await wipe()
      const digest = `dl-take-${end.toLowerCase()}`
      await mysqlAuthStore(db).putOneTime({
        digest,
        purpose: 'password-reset',
        userId: 'u1',
        payload: {},
        createdAt: 1,
        expiresAt: START + 60_000,
      })
      const where = 'purpose = ? AND digest = ?'
      const seq = await seqOf('auth_one_time_tokens', 'digest', digest)
      const { outcome, attempts } = await forcedDeadlock('take', end, {
        hold: (o) =>
          o.query('SELECT seq FROM auth_one_time_tokens WHERE seq = ? FOR UPDATE', [seq]),
        start: (c) => mysqlAuthStore(c).consumeOneTime(digest, 'password-reset'),
        // Takes the same secret through the unique index: its delete only commits with COMMIT.
        close: (o) =>
          o.query(`DELETE FROM auth_one_time_tokens WHERE ${where}`, ['password-reset', digest]),
      })
      expect(outcome.error).toBeUndefined()
      // Rolled back: the retry takes the secret. Committed: the other writer took it, so the
      // retry finds no row; never both.
      expect(outcome.value?.digest).toBe(end === 'COMMIT' ? undefined : digest)
      expect(attempts).toBe(2)
      expect(await mysqlAuthStore(db).findOneTime(digest, 'password-reset')).toBeUndefined()
    }
  })

  test('auth#40: an invitation take picked as a deadlock victim is retried', async () => {
    for (const end of ENDS) {
      await wipe()
      const invitation = `dl-inv-${end.toLowerCase()}`
      await mysqlAuthStore(db).addInvitation({
        id: invitation,
        teamId: 'tm',
        email: 'new@acme.test',
        role: 'member',
        digest: `${invitation}-code`,
        invitedBy: 'u1',
        createdAt: 1,
        expiresAt: START + 60_000,
      })
      const seq = await seqOf('team_invitations', 'id', invitation)
      const { outcome, attempts } = await forcedDeadlock('inv', end, {
        hold: (o) => o.query('SELECT seq FROM team_invitations WHERE seq = ? FOR UPDATE', [seq]),
        start: (c) => mysqlAuthStore(c).consumeInvitation(invitation),
        close: (o) => o.query('DELETE FROM team_invitations WHERE id = ?', [invitation]),
      })
      expect(outcome.error).toBeUndefined()
      expect(outcome.value?.id).toBe(end === 'COMMIT' ? undefined : invitation)
      expect(attempts).toBe(2)
      expect(await mysqlAuthStore(db).listInvitations('tm')).toEqual([])
    }
  })

  test('auth#40: setUserRoles picked as a deadlock victim is retried and leaves exactly the new set', async () => {
    for (const end of ENDS) {
      await wipe()
      const userId = await userWithPasskeys(mysqlAuthStore(db), `roles-${end}@acme.test`, 0, true)
      await mysqlAuthStore(db).setUserRoles(userId, ['alpha'])
      const { outcome, attempts } = await forcedDeadlock('roles', end, {
        // An uncommitted 'beta': the store's delete locks 'alpha', then waits for 'beta'.
        hold: (o) =>
          o.query("INSERT INTO user_roles (user_id, role) VALUES (?, 'beta')", [Number(userId)]),
        start: (c) => mysqlAuthStore(c).setUserRoles(userId, ['beta', 'gamma']),
        close: (o) =>
          o.query("SELECT role FROM user_roles WHERE user_id = ? AND role = 'alpha' FOR UPDATE", [
            Number(userId),
          ]),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(2)
      // Committed: the retry deletes the other writer's 'beta' too, then inserts it again (no
      // duplicate key); rolled back: the same set. Never 'alpha', never a mix.
      expect(await mysqlAuthStore(db).listUserRoles(userId)).toEqual(['beta', 'gamma'])
    }
  })

  test('auth#40: replaceRecoveryCodes picked as a deadlock victim is retried and leaves exactly the new codes', async () => {
    for (const end of ENDS) {
      await wipe()
      const userId = `rc-${end.toLowerCase()}`
      await mysqlAuthStore(db).replaceRecoveryCodes(userId, ['code-a'])
      const { outcome, attempts } = await forcedDeadlock('codes', end, {
        // An uncommitted 'code-b': the store's delete locks 'code-a' (it sorts first), then waits.
        hold: (o) =>
          o.query("INSERT INTO two_factor_recovery_codes (user_id, digest) VALUES (?, 'code-b')", [
            userId,
          ]),
        start: (c) => mysqlAuthStore(c).replaceRecoveryCodes(userId, ['code-b', 'code-c']),
        close: (o) =>
          o.query(
            "SELECT digest FROM two_factor_recovery_codes WHERE user_id = ? AND digest = 'code-a' FOR UPDATE",
            [userId],
          ),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(2)
      expect(await mysqlAuthStore(db).countRecoveryCodes(userId)).toBe(2)
      expect(await mysqlAuthStore(db).consumeRecoveryCode(userId, 'code-a')).toBe(false)
      expect(await mysqlAuthStore(db).consumeRecoveryCode(userId, 'code-b')).toBe(true)
      expect(await mysqlAuthStore(db).consumeRecoveryCode(userId, 'code-c')).toBe(true)
    }
  })

  test('auth#40: createTeam picked as a deadlock victim is retried, or answers false when the other writer won', async () => {
    for (const end of ENDS) {
      await wipe()
      const team = `dl-team-${end.toLowerCase()}`
      const { outcome, attempts } = await forcedDeadlock('team', end, {
        // An uncommitted membership: the store inserts the team, then waits on this key.
        hold: (o) =>
          o.query("INSERT INTO team_members (team_id, user_id, role) VALUES (?, 'u1', 'member')", [
            team,
          ]),
        start: (c) =>
          mysqlAuthStore(c).createTeam(
            { id: team, name: 'T', slug: null, personal: false, createdAt: 1 },
            { teamId: team, userId: 'u1', role: 'owner' },
          ),
        close: (o) => o.query('SELECT id FROM teams WHERE id = ? LOCK IN SHARE MODE', [team]),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(2)
      // Rolled back: the retry creates the team and its owner. Committed: the membership is taken,
      // so the retry rolls back as a whole and answers false (no team without its owner row).
      expect(outcome.value).toBe(end === 'ROLLBACK')
      expect((await mysqlAuthStore(db).findTeam(team)) !== undefined).toBe(end === 'ROLLBACK')
      const members = await mysqlAuthStore(db).listMembers(team)
      expect(members.map((m) => [m.userId, m.role])).toEqual([
        ['u1', end === 'ROLLBACK' ? 'owner' : 'member'],
      ])
    }
  })

  test('auth#40: renameTeamRole picked as a deadlock victim is retried and counts the rows it renamed', async () => {
    for (const end of ENDS) {
      await wipe()
      const team = `dl-rename-${end.toLowerCase()}`
      const invitation = `${team}-inv`
      await mysqlAuthStore(db).createTeam(
        { id: team, name: 'T', slug: null, personal: false, createdAt: 1 },
        { teamId: team, userId: 'u1', role: 'owner' },
      )
      await mysqlAuthStore(db).putMember({ teamId: team, userId: 'u2', role: 'editor' })
      await mysqlAuthStore(db).addInvitation({
        id: invitation,
        teamId: team,
        email: 'new@acme.test',
        role: 'editor',
        digest: `${invitation}-code`,
        invitedBy: 'u1',
        createdAt: 1,
        expiresAt: START + 60_000,
      })
      const { outcome, attempts } = await forcedDeadlock('rename', end, {
        // The store renames the members first (locking them), then waits on this invitation.
        hold: (o) =>
          o.query('SELECT id FROM team_invitations WHERE id = ? FOR UPDATE', [invitation]),
        start: (c) => mysqlAuthStore(c).renameTeamRole('editor', 'writer'),
        close: (o) =>
          o.query("SELECT role FROM team_members WHERE team_id = ? AND user_id = 'u2' FOR UPDATE", [
            team,
          ]),
        commit: (o) =>
          o.query("UPDATE team_invitations SET role = 'viewer' WHERE id = ?", [invitation]),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(2)
      // Committed: the invitation became 'viewer' meanwhile, so only the member is renamed.
      expect(outcome.value).toBe(end === 'COMMIT' ? 1 : 2)
      expect((await mysqlAuthStore(db).findMember(team, 'u2'))?.role).toBe('writer')
      expect((await mysqlAuthStore(db).listInvitations(team)).map((i) => i.role)).toEqual([
        end === 'COMMIT' ? 'viewer' : 'writer',
      ])
    }
  })

  test('auth#40: a counter increment picked as a deadlock victim is retried and counts once', async () => {
    for (const end of ENDS) {
      await wipe()
      const clock = manualClock(START)
      const key = `login:ip:${end}`
      const stored = createHash('sha256').update(key).digest('hex')
      await mysqlCounterStore(db, clock).set(key, 3, 60_000)
      const seq = await seqOf('auth_counters', 'key', stored)
      const { outcome, attempts } = await forcedDeadlock('counter', end, {
        hold: (o) => o.query('SELECT seq FROM auth_counters WHERE seq = ? FOR UPDATE', [seq]),
        // The upsert locks the key's index entry (a duplicate), then waits for the row.
        start: (c) => mysqlCounterStore(c, clock).increment(key, 60_000),
        close: (o) =>
          o.query('SELECT value FROM auth_counters WHERE `key` = ? FOR UPDATE', [stored]),
        commit: (o) => o.query('UPDATE auth_counters SET value = value + 10 WHERE seq = ?', [seq]),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(2)
      // The rolled-back attempt's +1 is gone; the retry adds exactly one to what is committed.
      const expected = end === 'COMMIT' ? 14 : 4
      expect(outcome.value).toBe(expected)
      expect(await mysqlCounterStore(db, clock).get(key)).toBe(expected)
    }
  })

  /**
   * auth#40: `bumpCredentialsEpoch` runs in the retry helper like every store transaction, but on
   * its own it holds a single row lock (an `UPDATE` by primary key, then a plain read), so it
   * cannot close a lock cycle: there is no forced-deadlock test for it (the unit suite proves the
   * wiring). Measured here instead, on the real servers, is what the epoch promises: a bump that
   * waits behind another writer's lock still raises the epoch once, from what that writer left, and
   * parallel bumps each read their own value.
   */
  test('auth#40: bumpCredentialsEpoch raises the epoch exactly once per call, behind a lock and in parallel', async () => {
    for (const end of ENDS) {
      await wipe()
      const store = mysqlAuthStore(db)
      const userId = await userWithPasskeys(store, `epoch-${end}@acme.test`, 0, true)
      expect(await store.bumpCredentialsEpoch?.(userId)).toBe(1)
      // The other writer holds a shared lock on the user, the store's UPDATE waits for the
      // exclusive one, then the other writer upgrades its own lock. MySQL 8.4 and MariaDB 11.4
      // grant the upgrade (the store holds nothing yet), so no deadlock: the store runs once.
      const { outcome, attempts } = await forcedDeadlock('epoch', end, {
        hold: (o) =>
          o.query('SELECT id FROM users WHERE id = ? LOCK IN SHARE MODE', [Number(userId)]),
        start: async (c) => mysqlAuthStore(c).bumpCredentialsEpoch?.(userId),
        close: (o) => o.query('SELECT id FROM users WHERE id = ? FOR UPDATE', [Number(userId)]),
        commit: (o) =>
          o.query('UPDATE users SET credentials_epoch = credentials_epoch + 10 WHERE id = ?', [
            Number(userId),
          ]),
      })
      expect(outcome.error).toBeUndefined()
      expect(attempts).toBe(1)
      // The bump lands on what the other writer committed, and its read sees that bump.
      const expected = end === 'COMMIT' ? 12 : 2
      expect(outcome.value).toBe(expected)

      // Parallel bumps on separate connections: every call gets its own, distinct epoch.
      const instances = await Promise.all(Array.from({ length: 6 }, () => open()))
      const bumps = await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          mysqlAuthStore(instances[i % instances.length] ?? db).bumpCredentialsEpoch?.(userId),
        ),
      )
      expect([...bumps].sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual(
        Array.from({ length: 12 }, (_, i) => expected + 1 + i),
      )
      expect(await store.bumpCredentialsEpoch?.(userId)).toBe(expected + 13)
    }
  })

  test("auth#36: a session row with a newer method reads as 'unknown' with one warning", async () => {
    await wipe()
    const warnings: unknown[] = []
    const store = mysqlAuthStore(db, { logger: { warn: (_m, c) => void warnings.push(c) } })
    await store.createSession(session('it-social', 'u-36', 'social'))
    expect((await store.findSession('it-social'))?.method).toBe('unknown')
    expect((await store.listUserSessions('u-36')).map((x) => x.method)).toEqual(['unknown'])
    expect(warnings).toEqual([{ store: 'mysql', column: 'auth_sessions.method', value: 'social' }])
  })

  test('createAppIdentity: the password only in the app environment, a sign-in, a second instance sees it', async () => {
    await wipe()
    expect(process.env['DB_PASSWORD']).toBeUndefined()
    const env = { DB_PASSWORD: server.password } // only where the framework's app.env() has it
    const first = await createAppIdentity({ ...base, auth: {}, database: section(), env })
    try {
      expect([first.driver, first.dialect]).toEqual(['database', 'mysql'])
      expect(await first.tablesMissing?.()).toBe(false)
      const auth = first.native?.auth
      if (auth === undefined) throw new Error('expected the native engine')
      await auth.system.createUser({
        name: 'Ada',
        email: 'ada@acme.test',
        password: PASSWORD,
        verified: true,
      })
      const browser = new Browser()
      const login = await auth.passwords.login(browser.req, {
        email: 'ada@acme.test',
        password: PASSWORD,
      })
      expect(login.status).toBe('signed-in')
    } finally {
      await first.close()
    }
    // A restart (or another server) finds the account: it lives in the database, not in memory.
    const second = await createAppIdentity({ ...base, auth: {}, database: section(), env })
    try {
      const auth = second.native?.auth
      const login = await auth?.passwords.login(new Browser().req, {
        email: 'ada@acme.test',
        password: PASSWORD,
      })
      expect(login?.status).toBe('signed-in')
    } finally {
      await second.close()
    }
  })

  test('the app ORM connection is shared when the provider passes it', async () => {
    await wipe()
    const shared = await open()
    const identity = await createAppIdentity({
      ...base,
      auth: {},
      database: section(),
      env: { DB_PASSWORD: server.password },
      frameworkConnection: () => shared,
    })
    try {
      expect(identity.dialect).toBe('mysql')
      const created = await identity.native?.auth.system.createUser({
        name: 'Bo',
        email: 'bo@acme.test',
        password: PASSWORD,
        verified: true,
      })
      expect(created?.email).toBe('bo@acme.test')
    } finally {
      await identity.close()
    }
    // close() leaves the app's connection open: it is the app's to close.
    expect((await shared.run(sql`SELECT 1 AS one`)).rows[0]?.['one']).toBe(1)
  })

  test('never in memory: missing tables or a wrong password stop the boot with the fix', async () => {
    const admin = await mysql.createConnection({ uri: server.uri })
    try {
      await admin.query('CREATE DATABASE IF NOT EXISTS empty_app')
    } finally {
      await admin.end()
    }
    await expect(
      createAppIdentity({
        ...base,
        auth: {},
        database: section('empty_app'),
        env: { DB_PASSWORD: server.password },
      }),
    ).rejects.toThrow(/auth:migration/)
    const wrong = createAppIdentity({
      ...base,
      auth: {},
      database: section(),
      env: { DB_PASSWORD: 'not-the-password' }, // trufflehog:ignore
    })
    // The server's own refusal (access denied), never an identity that quietly runs in memory.
    await expect(wrong).rejects.toThrow(/denied/i)
  })
})
