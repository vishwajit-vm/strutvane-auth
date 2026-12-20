/**
 * The hardened Better Auth adapter on real PostgreSQL 18: the shared identity contract (the same
 * suite the native engine passes), plus Better Auth specifics and TRIPWIRES. A tripwire pins
 * current Better Auth behaviour that the adapter documents as a risk or works around; if one fails
 * after an upgrade, Better Auth changed: re-read ADR-0013 and the adapter docs, then update both.
 */
import { randomBytes } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest'
import { BETTER_AUTH_DEPRECATION, createBetterAuthEngine } from '../../src/identity/better-auth.ts'
import { memoryRateLimitStore } from '../../src/identity/rate-limit.ts'
import { postgresRateLimitStore, rateLimitTableSql } from '../../src/postgres/index.ts'
import {
  browserRequest,
  freshIp,
  newJar,
  runIdentityContract,
  store,
  TEST_PASSWORD,
  testEmail,
} from '../../src/testing/index.ts'
import { createDatabase, type TestDatabase } from './helpers.ts'

// Registered at import, before the contract builds the first engine: the adapter is deprecated
// (ADR-0023) and says so once per process.
const deprecations: Error[] = []
process.on('warning', (warning) => {
  if ((warning as Error & { code?: string }).code === 'STRUTVANE_AUTH_BETTER_AUTH')
    deprecations.push(warning)
})

const secret = randomBytes(32).toString('base64')
const DEV = 'http://localhost:3000'
const noop = async (): Promise<void> => undefined

runIdentityContract('better-auth', async (options) => {
  const db = await createDatabase()
  await db.admin.query(rateLimitTableSql())
  const engine = createBetterAuthEngine({
    pool: db.admin,
    secret,
    rateLimitStore: postgresRateLimitStore(db.admin), // shared storage, as ADR-0013 requires
    ...options,
  })
  await engine.migrate()
  return { engine, cleanup: () => db.drop() }
})

describe('Better Auth specifics', () => {
  let db: TestDatabase
  const reported: string[] = []
  let engine: ReturnType<typeof createBetterAuthEngine>
  const req = (jar = newJar()) => browserRequest(DEV, { jar, ip: freshIp() })

  beforeAll(async () => {
    db = await createDatabase()
    engine = createBetterAuthEngine({
      pool: db.admin,
      baseURL: DEV,
      secret,
      rateLimitStore: memoryRateLimitStore(),
      deliverPasswordReset: () => new Promise((resolve) => setTimeout(resolve, 300)), // a slow mailer
      onUnexpectedError: (context) => {
        reported.push(context)
      },
    })
    await engine.migrate()
  })
  afterAll(async () => db.drop())

  test('schema() describes every table for the Strutvane migration stream; compileMigrations agrees (CI cross-check)', async () => {
    expect(Object.keys(engine.schema()).sort()).toEqual([
      'account',
      'invitation',
      'member',
      'organization',
      'session',
      'user',
      'verification',
    ])
    const fresh = await createDatabase()
    try {
      const other = createBetterAuthEngine({
        pool: fresh.admin,
        baseURL: DEV,
        secret,
        rateLimitStore: memoryRateLimitStore(),
        deliverPasswordReset: noop,
      })
      const sql = await other.compileMigrations()
      expect((sql.match(/create table/gi) ?? []).length).toBe(7)
      expect(sql).toContain('"activeOrganizationId" text')
      await other.migrate()
      // Once migrated, Better Auth has nothing left to run (it emits at most a bare ";").
      expect((await other.compileMigrations()).replace(/[\s;]/g, '')).toBe('')
    } finally {
      await fresh.drop()
    }
  })

  test('user and tenant ids are UUIDs that survive the RLS policy cast (ADR-0007)', async () => {
    const s = await engine.signUp(
      { email: testEmail('uuid'), password: TEST_PASSWORD, name: 'U' },
      req(),
    )
    if (!s.ok) throw new Error('sign-up failed')
    const jar = store(newJar(), s)
    const t = await engine.createTenant(
      { name: 'Uuid', slug: `uuid-${randomBytes(3).toString('hex')}` },
      req(jar),
    )
    if (!t.ok) throw new Error('tenant not created')
    const cast = await db.admin.query<{ id: string }>("SELECT NULLIF($1, '')::uuid AS id", [
      t.value.tenantId,
    ])
    expect(cast.rows[0]?.id).toBe(t.value.tenantId)
  })

  test('password reset takes the same time for known and unknown emails, even with a slow mailer', async () => {
    const known = testEmail('timing')
    await engine.signUp({ email: known, password: TEST_PASSWORD, name: 'T' }, req())
    const time = async (address: string): Promise<number> => {
      const start = performance.now()
      expect((await engine.startPasswordReset({ email: address }, req())).ok).toBe(true)
      return performance.now() - start
    }
    await time(testEmail('warmup'))
    const knownMs = await time(known)
    const unknownMs = await time(testEmail('nobody'))
    expect(knownMs).toBeLessThan(250)
    expect(Math.abs(knownMs - unknownMs)).toBeLessThan(200)
  })

  test('TRIPWIRE: switching tenant does NOT rotate the Better Auth session token (why tenant is re-resolved per request)', async () => {
    const s = await engine.signUp(
      { email: testEmail('rot'), password: TEST_PASSWORD, name: 'R' },
      req(),
    )
    const jar = store(newJar(), s)
    const before = jar.get('better-auth.session_token')
    const t = await engine.createTenant(
      { name: 'Rot', slug: `rot-${randomBytes(3).toString('hex')}` },
      req(jar),
    )
    if (!t.ok) throw new Error('tenant not created')
    store(jar, await engine.switchTenant({ tenantId: t.value.tenantId }, req(jar)))
    expect(jar.get('better-auth.session_token')).toBe(before)
  })

  test('TRIPWIRE: the session keeps activeOrganizationId after membership removal (no FK); the adapter drops it', async () => {
    const owner = await engine.signUp(
      { email: testEmail('own'), password: TEST_PASSWORD, name: 'O' },
      req(),
    )
    const ownerJar = store(newJar(), owner)
    const t = await engine.createTenant(
      { name: 'Stale', slug: `stale-${randomBytes(3).toString('hex')}` },
      req(ownerJar),
    )
    if (!t.ok || !owner.ok) throw new Error('setup failed')
    store(ownerJar, await engine.switchTenant({ tenantId: t.value.tenantId }, req(ownerJar)))
    await engine.removeMemberAsSystem({ tenantId: t.value.tenantId, userId: owner.value.actor.id })
    const raw = await db.admin.query<{ active: string | null }>(
      'SELECT "activeOrganizationId" AS active FROM session WHERE "userId" = $1',
      [owner.value.actor.id],
    )
    expect(raw.rows.some((r) => r.active === t.value.tenantId)).toBe(true)
    const actor = await engine.getActor(req(ownerJar))
    expect(actor?.tenantId).toBeUndefined()
    expect(actor?.roles).toEqual([])
  })

  test("Better Auth's origin check stays on in every environment (it switches itself off under NODE_ENV=test)", async () => {
    expect(process.env['NODE_ENV']).toBe('test') // the condition under which Better Auth skips it
    const s = await engine.signUp(
      { email: testEmail('origin'), password: TEST_PASSWORD, name: 'O' },
      req(),
    )
    const jar = store(newJar(), s)
    const slug = () => `origin-${randomBytes(3).toString('hex')}`
    // A cookie-authenticated write from a foreign origin, and one with no origin at all.
    const foreign = browserRequest('https://evil.example', { jar, ip: freshIp() })
    const fromForeign = await engine.createTenant(
      { name: 'X', slug: slug() },
      new Request(`${DEV}/`, { method: 'POST', headers: foreign.headers }),
    )
    expect(fromForeign.ok ? 'ok' : fromForeign.error.code).toBe('forbidden')
    const bare = new Headers(foreign.headers)
    bare.delete('origin')
    const fromNowhere = await engine.createTenant(
      { name: 'X', slug: slug() },
      new Request(`${DEV}/`, { method: 'POST', headers: bare }),
    )
    expect(fromNowhere.ok ? 'ok' : fromNowhere.error.code).toBe('forbidden')
    // The same write from the app's own origin works.
    expect((await engine.createTenant({ name: 'X', slug: slug() }, req(jar))).ok).toBe(true)
  })

  test('a client-sent x-strutvane-client-ip header is never forwarded (cannot poison the stored session IP)', async () => {
    const r = browserRequest(DEV, { ip: '198.51.100.77' })
    r.headers.set('x-strutvane-client-ip', '6.6.6.6')
    const s = await engine.signUp(
      { email: testEmail('ipspoof'), password: TEST_PASSWORD, name: 'I' },
      r,
    )
    if (!s.ok) throw new Error('sign-up failed')
    const row = await db.admin.query<{ ip: string }>(
      'SELECT "ipAddress" AS ip FROM session WHERE "userId" = $1',
      [s.value.actor.id],
    )
    expect(row.rows[0]?.ip).not.toBe('6.6.6.6')
  })

  test('a database outage becomes internal_error / anonymous, is reported, and never hits stderr', async () => {
    const outage = await createDatabase()
    const contexts: string[] = []
    const fragile = createBetterAuthEngine({
      pool: outage.admin,
      baseURL: DEV,
      secret,
      rateLimitStore: memoryRateLimitStore(),
      deliverPasswordReset: noop,
      onUnexpectedError: (context) => {
        contexts.push(context)
      },
    })
    await fragile.migrate()
    const s = await fragile.signUp(
      { email: testEmail('down'), password: TEST_PASSWORD, name: 'O' },
      req(),
    )
    const jar = store(newJar(), s)
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    await outage.admin.end()
    const signIn = await fragile.signIn(
      { email: testEmail('down2'), password: TEST_PASSWORD },
      req(),
    )
    expect(signIn.ok ? null : signIn.error).toEqual({ code: 'internal_error', status: 500 })
    expect(await fragile.getActor(req(jar))).toBeNull()
    expect(consoleError).not.toHaveBeenCalled()
    expect(contexts).toContain('signIn')
    consoleError.mockRestore()
    await outage.drop().catch(() => undefined)
  })

  test("an app's actorAttributes cannot set the native engine's token keys on a session actor", async () => {
    const forging = createBetterAuthEngine({
      pool: db.admin,
      baseURL: DEV,
      secret,
      rateLimitStore: memoryRateLimitStore(),
      deliverPasswordReset: noop,
      actorAttributes: () => ({ plan: 'pro', tokenTeam: 'x', tokenAbilities: ['*'] }),
    })
    const s = await forging.signUp(
      { email: testEmail('attrs'), password: TEST_PASSWORD, name: 'A' },
      req(),
    )
    const attrs = s.ok ? s.value.actor.attrs : {}
    expect(attrs['plan']).toBe('pro')
    expect(Object.hasOwn(attrs, 'tokenTeam')).toBe(false)
    expect(Object.hasOwn(attrs, 'tokenAbilities')).toBe(false)
  })

  test('refuses weak configuration at boot', () => {
    const base = {
      pool: db.admin,
      baseURL: DEV,
      deliverPasswordReset: noop,
      rateLimitStore: memoryRateLimitStore(),
    }
    expect(() => createBetterAuthEngine({ ...base, secret: 'short' })).toThrow(TypeError)
    expect(() =>
      createBetterAuthEngine({ ...base, secret, rateLimitStore: undefined as never }),
    ).toThrow(TypeError)
    expect(() => createBetterAuthEngine({ ...base, secret, trustedProxies: ['nope'] })).toThrow(
      TypeError,
    )
  })

  test('no unexpected errors were reported by the specifics engine', () => {
    expect(reported).toEqual([])
  })
})

describe('deprecation (ADR-0023)', () => {
  test('using the adapter emitted ONE DeprecationWarning that names the open findings', async () => {
    // Every suite above built engines; the notice is once per process.
    await new Promise((r) => setImmediate(r))
    expect(deprecations).toHaveLength(1)
    expect(deprecations[0]?.name).toBe('DeprecationWarning')
    expect(deprecations[0]?.message).toBe(BETTER_AUTH_DEPRECATION)
    expect(BETTER_AUTH_DEPRECATION).toMatch(
      /raw session and reset tokens.*__Secure-.*rotation.*trustedOrigins.*idleMinutes/,
    )
  })
})
