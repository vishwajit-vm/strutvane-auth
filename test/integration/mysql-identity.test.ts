/**
 * Persistent sign-in on real MySQL 8.4 and MariaDB 11.4 servers (acceptance 2026-12-13 N-03).
 *
 * Regression: MySQL is the installer's default database, yet auth had no store for it and kept
 * accounts in memory with only a warning, so nobody could sign in, even in production. Here:
 * - the same store contract as memory, SQLite and PostgreSQL, on the tables the app's migrations
 *   create (the skeleton's users migration plus auth's, run by the framework's migrator);
 * - the atomic operations under truly parallel connections (single use, the last-owner guard,
 *   counters), which only a real server shows;
 * - `createAppIdentity` from the skeleton's flat config/database.ts, with the password only in the
 *   environment the app booted with (not in `process.env`, N-02): a persistent store, a sign-in,
 *   and a second instance that sees the account; never an in-memory fallback.
 *
 * Each server is a throwaway container with a unique name, bound to 127.0.0.1 on a random port and
 * removed afterwards (also on failure). No Docker files are written (ADR-0006).
 */
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { rmSync } from 'node:fs'
import {
  Connection,
  connectMysqlFamily,
  replayInSandbox,
  runMigrations,
  sql,
} from '@strutvane/framework/database'
import mysql from 'mysql2/promise'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import { manualClock } from '../../src/engine/ports/clock.ts'
import { mysqlAuthStore, mysqlCounterStore } from '../../src/engine/store/mysql.ts'
import { createAppIdentity } from '../../src/identity/app-identity.ts'
import { Browser, PASSWORD, START } from '../engine/helpers/harness.ts'
import { appMigrationsFolder } from '../support/compile-auth-schema.ts'
import {
  removeKeeping,
  session,
  storeContract,
  userWithPasskeys,
} from '../support/store-contract.ts'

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
  const remove = (): void => {
    try {
      docker('rm', '-f', name)
    } catch {
      // already gone
    }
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
    docker(
      'run',
      '--rm',
      '-d',
      '--name',
      name,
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
