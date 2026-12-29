import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterAll, describe, expect, it } from 'vitest'
import { manualClock } from '../../src/engine/ports/clock.ts'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { memoryAuthStore, memoryCounterStore } from '../../src/engine/store/memory.ts'
import { postgresAuthStore, postgresCounterStore } from '../../src/engine/store/postgres.ts'
import { sessionMethodReader } from '../../src/engine/store/session-method.ts'
import { sqliteAuthStore, sqliteCounterStore } from '../../src/engine/store/sqlite.ts'
import { sqliteWithAuthSchema } from '../support/auth-schema.ts'
import {
  MEMBERSHIP_A,
  removeKeeping,
  session,
  storeContract,
  UUID_1,
  user,
  userWithPasskeys,
} from '../support/store-contract.ts'
import { Browser, harness, rejectsWith, START } from './helpers/harness.ts'
import { pgliteSchemaClient } from './helpers/pg.ts'

const dir = mkdtempSync(join(tmpdir(), 'sv-auth-'))
/** Every file-backed connection, closed before the folder is removed (Windows keeps open files locked). */
const opened: DatabaseSync[] = []
/** A connection to `file`; the first one migrates it (as `node strut migrate` would). */
const openFile = (file: string): DatabaseSync => {
  const db = existsSync(file) ? new DatabaseSync(file) : sqliteWithAuthSchema(file)
  opened.push(db)
  return db
}
afterAll(() => {
  for (const db of opened) db.close()
  rmSync(dir, { recursive: true, force: true })
})

const STORES: [string, () => AuthStore][] = [
  ['memory', () => memoryAuthStore()],
  ['sqlite', () => sqliteAuthStore(sqliteWithAuthSchema())],
  ['postgres', () => postgresAuthStore(pgliteSchemaClient())],
]

describe.each(STORES)('store contract (%s)', (_name, make) => {
  storeContract(make)
})

describe('B-19: removing a member and its team-bound tokens is one transaction (SQL stores)', () => {
  const team = { id: UUID_1, name: 'Acme', slug: 'acme', personal: false, createdAt: 1 }
  const bound = {
    id: 't-bound',
    userId: 'u2',
    name: 'bound',
    digest: 'd-bound',
    abilities: ['*'],
    createdAt: 1,
    lastUsedAt: null,
    expiresAt: null,
    teamId: UUID_1,
    teamMembershipId: MEMBERSHIP_A,
  }
  /** A team owned by u1, u2 a member holding one token bound to it. */
  const seed = async (s: AuthStore) => {
    await s.createTeam(team, { teamId: UUID_1, userId: 'u1', role: 'owner' })
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    await s.addToken(bound)
  }
  /** The token delete fails once (a trigger), then works: the retry removes both. */
  const failsThenRetries = async (
    s: AuthStore,
    breakTokens: () => Promise<void>,
    fixTokens: () => Promise<void>,
  ) => {
    await seed(s)
    await breakTokens()
    await expect(s.removeMemberWithTokens(UUID_1, 'u2')).rejects.toThrow(/token delete failed/)
    // Rolled back together: the membership and the token are both still there.
    expect(await s.findMember(UUID_1, 'u2')).toBeDefined()
    expect((await s.listTokens('u2')).map((t) => t.id)).toEqual(['t-bound'])
    await fixTokens()
    expect(await s.removeMemberWithTokens(UUID_1, 'u2')).toBe('ok')
    expect(await s.findMember(UUID_1, 'u2')).toBeUndefined()
    expect(await s.listTokens('u2')).toEqual([])
  }

  it('SQLite: a failing token delete rolls the removal back; the retry removes both', async () => {
    const db = sqliteWithAuthSchema()
    try {
      await failsThenRetries(
        sqliteAuthStore(db),
        async () =>
          db.exec(
            "CREATE TRIGGER fail_tokens BEFORE DELETE ON personal_access_tokens BEGIN SELECT RAISE(ABORT, 'token delete failed'); END",
          ),
        async () => db.exec('DROP TRIGGER fail_tokens'),
      )
    } finally {
      db.close()
    }
  })

  it('PostgreSQL: a failing token delete rolls the removal back; the retry removes both', async () => {
    const schema = `tx${process.pid}_${Date.now()}`
    const client = pgliteSchemaClient(schema)
    await failsThenRetries(
      postgresAuthStore(client),
      async () => {
        await client.query(
          "CREATE FUNCTION fail_tokens() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'token delete failed'; END $$",
        )
        await client.query(
          'CREATE TRIGGER fail_tokens BEFORE DELETE ON personal_access_tokens FOR EACH ROW EXECUTE FUNCTION fail_tokens()',
        )
      },
      async () => {
        await client.query('DROP TRIGGER fail_tokens ON personal_access_tokens')
      },
    )
  })

  it('without the 0.5.3 token columns only the membership goes (SQLite, PostgreSQL)', async () => {
    const db = sqliteWithAuthSchema()
    try {
      for (const { name } of db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'personal_access_tokens' AND sql LIKE '%team_id%'",
        )
        .all() as { name: string }[])
        db.exec(`DROP INDEX "${name}"`)
      db.exec('ALTER TABLE personal_access_tokens DROP COLUMN team_member_seq')
      db.exec('ALTER TABLE personal_access_tokens DROP COLUMN team_id')
      const s = sqliteAuthStore(db)
      await s.createTeam(team, { teamId: UUID_1, userId: 'u1', role: 'owner' })
      await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
      expect(await s.removeMemberWithTokens(UUID_1, 'u2')).toBe('ok')
      expect(await s.findMember(UUID_1, 'u2')).toBeUndefined()
    } finally {
      db.close()
    }
    const client = pgliteSchemaClient(`nocol${process.pid}_${Date.now()}`)
    const pg = postgresAuthStore(client)
    await pg.createTeam(team, { teamId: UUID_1, userId: 'u1', role: 'owner' })
    await pg.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    await client.query(
      'ALTER TABLE personal_access_tokens DROP COLUMN team_member_seq, DROP COLUMN team_id',
    )
    // The token delete fails inside the transaction; the savepoint keeps the removal.
    expect(await pg.removeMemberWithTokens(UUID_1, 'u2')).toBe('ok')
    expect(await pg.findMember(UUID_1, 'u2')).toBeUndefined()
    expect(await pg.findMember(UUID_1, 'u1')).toBeDefined()
  })
})

describe('PostgreSQL: several app instances on one database, rows that fail closed', () => {
  it('bypass attempt: spreading attempts over two app instances does not double the limit', async () => {
    const shared = pgliteSchemaClient()
    const clock = manualClock(START)
    const config = { lockout: { threshold: 1000 } }
    const one = harness({ store: 'postgres', pg: shared, clock, config })
    const two = harness({ store: 'postgres', pg: shared, clock, config })
    for (let i = 0; i < 10; i++)
      await rejectsWith(
        () =>
          (i % 2 === 0 ? one : two).auth.passwords.login(new Browser('198.51.100.1').req, {
            email: `x${i}@acme.test`,
            password: 'wrong password!',
          }),
        'invalid_credentials',
      )
    for (const instance of [one, two])
      await rejectsWith(
        () =>
          instance.auth.passwords.login(new Browser('198.51.100.1').req, {
            email: 'y@acme.test',
            password: 'wrong password!',
          }),
        'rate_limited',
      )
  })

  it('a single-use record is consumed once across two instances', async () => {
    const shared = pgliteSchemaClient()
    const [a, b] = [postgresAuthStore(shared), postgresAuthStore(shared)]
    await a.putOneTime({
      digest: 'd',
      purpose: 'email-link',
      userId: null,
      payload: { nonce: 'n' },
      createdAt: 1,
      expiresAt: 2,
    })
    const results = await Promise.all([
      a.consumeOneTime('d', 'email-link'),
      b.consumeOneTime('d', 'email-link'),
    ])
    expect(results.filter((r) => r !== undefined)).toHaveLength(1)
    expect(results.find((r) => r !== undefined)?.payload).toEqual({ nonce: 'n' })
  })

  it('unknown session states and one-time purposes fail closed', async () => {
    const client = pgliteSchemaClient()
    const store = postgresAuthStore(client)
    for (const [state, method] of [
      ['Two-Factor', 'password'],
      ['pending', 'password'],
      ['pending', 'sso'],
    ] as const) {
      await client.query(
        `INSERT INTO auth_sessions (id, user_id, state, method, created_at, last_activity, expires_at, idle_ms, remember)
         VALUES ($1, 'u', $2, $3, 1, 1, 9999999999999, 1000, false)`,
        [`${state}|${method}`, state, method],
      )
      await expect(store.findSession(`${state}|${method}`), `${state} ${method}`).rejects.toThrow(
        TypeError,
      )
    }
    await client.query(
      `INSERT INTO auth_one_time_tokens (digest, purpose, user_id, payload, created_at, expires_at)
       VALUES ('x', 'magic', NULL, '{}', 1, 2)`,
    )
    await expect(store.findOneTime('x', 'magic' as never)).rejects.toThrow(TypeError)
  })

  it('a corrupt number column fails closed instead of reading as NaN', async () => {
    const client = pgliteSchemaClient()
    const store = postgresAuthStore(client)
    const id = (await store.createUser(user(UUID_1, 'a@b.io')))?.id ?? ''
    await client.query("ALTER TABLE users ALTER COLUMN two_factor_last_step TYPE text USING 'soon'")
    await expect(store.findUserById(id)).rejects.toThrow(TypeError)
  })

  it('a corrupt timestamp in the users table fails closed instead of reading as NaN', async () => {
    const client = pgliteSchemaClient()
    const store = postgresAuthStore(client)
    const id = (await store.createUser(user(UUID_1, 'a@b.io')))?.id ?? ''
    await client.query(
      "ALTER TABLE users ALTER COLUMN email_verified_at TYPE text USING 'yesterday-ish'",
    )
    await expect(store.findUserById(id)).rejects.toThrow(TypeError)
  })
})

describe('SQLite across connections (several app processes on one database)', () => {
  it('single-use holds across two connections to the same file', async () => {
    const file = join(dir, 'shared.sqlite')
    const a = sqliteAuthStore(openFile(file))
    const b = sqliteAuthStore(openFile(file))
    await a.putOneTime({
      digest: 'd',
      purpose: 'email-link',
      userId: 'u',
      payload: {},
      createdAt: 1,
      expiresAt: 2,
    })
    const id = (await a.createUser(user(UUID_1, 'a@b.io')))?.id ?? ''
    expect(await b.consumeOneTime('d', 'email-link')).toBeDefined()
    expect(await a.consumeOneTime('d', 'email-link')).toBeUndefined()
    expect(await b.advanceTotpStep(id, 5)).toBe(true)
    expect(await a.advanceTotpStep(id, 5)).toBe(false)
  })

  it('an unknown session state in a row fails closed (never read as an active session)', async () => {
    // An ORM store or a hand-edited row may hold values the schema CHECK would refuse (a
    // case-insensitive column, a new state from a later version). Mapping "anything else" to
    // 'active' would turn a pending two-factor session into a signed-in one.
    const db = sqliteWithAuthSchema()
    const store = sqliteAuthStore(db)
    for (const [state, method] of [
      ['Two-Factor', 'password'],
      ['pending', 'password'],
      ['two-factor ', 'password'],
      // An unknown method does not rescue an unknown state: the row still throws.
      ['pending', 'sso'],
    ] as const) {
      db.prepare(
        `INSERT INTO auth_sessions (id, user_id, state, method, created_at, last_activity, expires_at, idle_ms, remember)
         VALUES (?, 'u', ?, ?, 1, 1, 9999999999999, 1000, 0)`,
      ).run(`${state}|${method}`, state, method)
      await expect(store.findSession(`${state}|${method}`), `${state} ${method}`).rejects.toThrow(
        TypeError,
      )
    }
  })

  it('the last-owner guard and the passkey counter are atomic across two connections', async () => {
    const file = join(dir, 'guards.sqlite')
    const a = sqliteAuthStore(openFile(file))
    const b = sqliteAuthStore(openFile(file))
    await a.createTeam(
      { id: 't', name: 'T', slug: null, personal: false, createdAt: 1 },
      { teamId: 't', userId: 'u1', role: 'owner' },
    )
    await a.putMember({ teamId: 't', userId: 'u2', role: 'owner' })
    // Each connection removes the OTHER owner: the second must see the first's write.
    expect(await a.changeMemberRole('t', 'u2', 'member')).toBe('ok')
    expect(await b.changeMemberRole('t', 'u1', null)).toBe('last-admin')
    expect(await b.changeMemberRole('t', 'nobody', null)).toBe('not-found')
    await a.addPasskey({
      id: 'p',
      userId: 'u1',
      name: 'k',
      credentialId: 'c',
      publicKey: 'x',
      counter: 5,
      transports: [],
      backedUp: false,
      createdAt: 1,
      lastUsedAt: null,
    })
    expect(
      await a.advancePasskeyCounter('p', 5, { counter: 6, lastUsedAt: 2, backedUp: false }),
    ).toBe(true)
    expect(
      await b.advancePasskeyCounter('p', 5, { counter: 6, lastUsedAt: 3, backedUp: false }),
    ).toBe(false)
  })

  it('bypass attempt: spreading attempts over two app instances does not double the limit', async () => {
    const file = join(dir, 'limits.sqlite')
    const clock = manualClock(START)
    const one = harness({
      store: 'sqlite',
      db: openFile(file),
      clock,
      config: { lockout: { threshold: 1000 } },
    })
    const two = harness({
      store: 'sqlite',
      db: openFile(file),
      clock,
      config: { lockout: { threshold: 1000 } },
    })
    for (let i = 0; i < 10; i++) {
      const instance = i % 2 === 0 ? one : two
      await rejectsWith(
        () =>
          instance.auth.passwords.login(new Browser('198.51.100.1').req, {
            email: `x${i}@acme.test`,
            password: 'wrong password!',
          }),
        'invalid_credentials',
      )
    }
    await rejectsWith(
      () =>
        one.auth.passwords.login(new Browser('198.51.100.1').req, {
          email: 'y@acme.test',
          password: 'wrong password!',
        }),
      'rate_limited',
    )
    await rejectsWith(
      () =>
        two.auth.passwords.login(new Browser('198.51.100.1').req, {
          email: 'y@acme.test',
          password: 'wrong password!',
        }),
      'rate_limited',
    )
  })

  it('counter stores expire values and restart from 1', async () => {
    for (const [name, make] of [
      ['memory', (c: ReturnType<typeof manualClock>) => memoryCounterStore(c)],
      [
        'sqlite',
        (c: ReturnType<typeof manualClock>) => sqliteCounterStore(sqliteWithAuthSchema(), c),
      ],
      [
        'postgres',
        (c: ReturnType<typeof manualClock>) => postgresCounterStore(pgliteSchemaClient(), c),
      ],
    ] as const) {
      const clock = manualClock(START)
      const counters = make(clock)
      expect(await counters.increment('k', 1000), name).toBe(1)
      expect(await counters.increment('k', 1000)).toBe(2)
      expect(await counters.get('k')).toBe(2)
      clock.advance(1000)
      expect(await counters.get('k')).toBeUndefined()
      expect(await counters.increment('k', 1000)).toBe(1)
      await counters.set('k', 42, 500)
      expect(await counters.get('k')).toBe(42)
      await counters.delete('k')
      expect(await counters.get('k')).toBeUndefined()
    }
  })
})

/** A logger that records each warning's context. */
const recorder = () => {
  const warnings: Readonly<Record<string, unknown>>[] = []
  return {
    warnings,
    logger: {
      warn: (_message: string, context?: Readonly<Record<string, unknown>>) =>
        void warnings.push(context ?? {}),
    },
  }
}

describe("auth#36: an unknown session method reads as 'unknown' with one warning, never a throw", () => {
  const ROWS = [
    ['d-social-1', 'social'],
    ['d-social-2', 'social'],
    ['d-sso', 'SSO'],
    ['d-ok', 'email-link'],
  ] as const

  /** Every row read twice (find + list): each unknown VALUE is warned about exactly once. */
  const check = async (store: AuthStore, warnings: Readonly<Record<string, unknown>>[]) => {
    for (const [digest, method] of ROWS) {
      const found = await store.findSession(digest)
      expect(found?.method, method).toBe(method === 'email-link' ? 'email-link' : 'unknown')
      expect(found?.state).toBe('active')
    }
    expect((await store.listUserSessions('u')).map((x) => x.method).sort()).toEqual([
      'email-link',
      'unknown',
      'unknown',
      'unknown',
    ])
    expect(warnings.map((w) => w['value']).sort()).toEqual(['SSO', 'social'])
    expect(warnings.every((w) => w['column'] === 'auth_sessions.method')).toBe(true)
  }

  it('SQLite', async () => {
    const db = sqliteWithAuthSchema()
    try {
      const { warnings, logger } = recorder()
      const store = sqliteAuthStore(db, { logger })
      for (const [digest, method] of ROWS)
        db.prepare(
          `INSERT INTO auth_sessions (id, user_id, state, method, created_at, last_activity, expires_at, idle_ms, remember)
           VALUES (?, 'u', 'active', ?, 1, 1, 9999999999999, 1000, 0)`,
        ).run(digest, method)
      await check(store, warnings)
      expect(warnings[0]?.['store']).toBe('sqlite')
    } finally {
      db.close()
    }
  })

  it('PostgreSQL', async () => {
    const client = pgliteSchemaClient()
    const { warnings, logger } = recorder()
    const store = postgresAuthStore(client, { logger })
    for (const [digest, method] of ROWS)
      await client.query(
        `INSERT INTO auth_sessions (id, user_id, state, method, created_at, last_activity, expires_at, idle_ms, remember)
         VALUES ($1, 'u', 'active', $2, 1, 1, 9999999999999, 1000, false)`,
        [digest, method],
      )
    await check(store, warnings)
    expect(warnings[0]?.['store']).toBe('postgres')
  })

  it('memory', async () => {
    const { warnings, logger } = recorder()
    const store = memoryAuthStore({ logger })
    for (const [digest, method] of ROWS) await store.createSession(session(digest, 'u', method))
    await check(store, warnings)
  })

  it('the reader: inert log values, a bounded memory, and a broken or missing logger never throws', () => {
    const { warnings, logger } = recorder()
    const read = sessionMethodReader('test', logger)
    expect(read('social\u0000\n<script>'.repeat(10))).toBe('unknown')
    expect(warnings[0]?.['value']).toMatch(/^[\x20-\x7e]{1,40}$/)
    expect(read(42)).toBe('unknown')
    expect(warnings[1]?.['value']).toBe('(number)')
    for (let i = 0; i < 100; i++) expect(read(`m${i}`)).toBe('unknown')
    expect(warnings.length).toBe(32)
    const broken = sessionMethodReader('test', {
      warn: () => {
        throw new Error('logger down')
      },
    })
    expect(broken('social')).toBe('unknown')
    expect(sessionMethodReader('test', undefined)('social')).toBe('unknown')
    expect(read('password')).toBe('password')
  })
})

describe('auth#35: two removals at once of the last two passkeys leave one (every store)', () => {
  /** Remove both of a passwordless user's two passkeys at once, through two store instances. */
  const race = async (first: AuthStore, second: AuthStore, email: string) => {
    const userId = await userWithPasskeys(first, email, 2, false, email.split('@')[0])
    const prefix = email.split('@')[0] ?? ''
    const results = await Promise.all([
      removeKeeping(first)(userId, `${prefix}-1`, ['password', 'passkey']),
      removeKeeping(second)(userId, `${prefix}-2`, ['password', 'passkey']),
    ])
    expect([...results].sort()).toEqual(['last-sign-in-method', 'ok'])
    expect(await first.listPasskeys(userId)).toHaveLength(1)
  }

  it('memory', async () => {
    const store = memoryAuthStore()
    for (let i = 0; i < 5; i++) await race(store, store, `m${i}@acme.test`)
  })

  it('SQLite, two connections to one file (two app processes)', async () => {
    const file = join(dir, 'passkey-race.sqlite')
    const a = sqliteAuthStore(openFile(file))
    const b = sqliteAuthStore(openFile(file))
    for (let i = 0; i < 5; i++) await race(a, b, `s${i}@acme.test`)
  })

  it('PostgreSQL (PGlite: serialised; the real-server race is in the integration suite)', async () => {
    const shared = pgliteSchemaClient()
    const [a, b] = [postgresAuthStore(shared), postgresAuthStore(shared)]
    for (let i = 0; i < 5; i++) await race(a, b, `p${i}@acme.test`)
  })
})
