// Engine selection for apps, the admin API and the contributed commands, without Docker (the
// PostgreSQL success paths run in test/integration/app-identity.test.ts).
import { mkdtempSync, rmSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { type AddressInfo, createServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Actor } from '@strutvane/framework/contracts'
import { createApp, HooksToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, test } from 'vitest'
import { IdentityAdminError, loadAuthProject, openIdentityAdmin } from '../src/admin.ts'
import commands, {
  type AuthCommandContext,
  migrationStamp,
  toMigrationFile,
} from '../src/commands.ts'
import type { AuthMail } from '../src/engine/ports/mailer.ts'
import {
  createAppIdentity,
  IdentitySetupError,
  isPostgres,
  poolOptionsFrom,
  sqliteFileFrom,
} from '../src/identity/app-identity.ts'
import { AUTH_MIGRATIONS } from '../src/migrations.ts'
import { createAuthProvider } from '../src/provider.ts'
import { AuthMailerToken } from '../src/tokens.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'

const dirs: string[] = []
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

const warnings: string[] = []
const logger = { warn: (m: string) => void warnings.push(m), error: () => undefined }
const base = {
  appUrl: 'http://localhost:3000',
  logger,
  deliverPasswordReset: async () => undefined,
}
const SECRET = 'x'.repeat(40)
const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}`

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-id-'))
  dirs.push(root)
  for (const [path, content] of Object.entries(files)) {
    await mkdir(join(root, path, '..'), { recursive: true })
    await writeFile(join(root, path), content)
  }
  return root
}

function cli(root: string, flags: Record<string, string> = {}) {
  const lines: string[] = []
  const ctx: AuthCommandContext = {
    flags,
    requireProject: () => ({ root }),
    out: {
      line: (t = '') => void lines.push(t),
      success: (t) => void lines.push(t),
      info: (t) => void lines.push(t),
      warn: (t) => void lines.push(t),
    },
  }
  return { ctx, lines }
}
/** A TCP port on 127.0.0.1 that nothing listens on (bound, then released). */
async function closedPort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

const run = (name: string, ctx: AuthCommandContext) => {
  const c = commands.find((x) => x.name === name)
  if (!c) throw new Error(name)
  return c.run(ctx)
}

describe('createAppIdentity: which engine an app runs on', () => {
  test('memory only when asked for, or for a bare app with no database outside production (N-03)', async () => {
    warnings.length = 0
    const plain = await createAppIdentity({ ...base, auth: {}, environment: 'local' })
    expect(plain.driver).toBe('memory')
    expect(plain.engine.name).toBe('native')
    expect(warnings.join()).toMatch(/no database is configured/)
    await plain.close()
    const asked = await createAppIdentity({
      ...base,
      auth: { session: { driver: 'memory' } },
      environment: 'testing',
      database: { default: 'sqlite', database: 'x.sqlite' },
    })
    expect(asked.driver).toBe('memory')
    await asked.close()
    // Production keeps nothing in memory: not by default, not when asked for.
    await expect(
      createAppIdentity({ ...base, auth: {}, environment: 'production' }),
    ).rejects.toThrow(IdentitySetupError)
    await expect(
      createAppIdentity({
        ...base,
        auth: { session: { driver: 'memory' } },
        environment: 'Production',
      }),
    ).rejects.toThrow(/refused in production/)
    // An unbuilt driver, or "database" with no database, stops the boot instead of a fallback.
    await expect(
      createAppIdentity({ ...base, auth: { session: { driver: 'valkey' } }, environment: 'local' }),
    ).rejects.toThrow(/"valkey" is not built/)
    await expect(
      createAppIdentity({
        ...base,
        auth: { session: { driver: 'database' } },
        environment: 'local',
      }),
    ).rejects.toThrow(/no database is configured/)
  })

  test('a configured database never falls back to memory: unknown engines and unreachable MySQL stop the boot (N-03)', async () => {
    const options = { ...base, auth: {}, appKey: APP_KEY, environment: 'local' }
    await expect(
      createAppIdentity({ ...options, database: { default: 'oracle', connection: {} } }),
    ).rejects.toThrow(/MySQL, MariaDB, PostgreSQL or SQLite, not in "oracle"/)
    // The older `connection` object shape is PostgreSQL's; MySQL reads the flat file.
    await expect(
      createAppIdentity({
        ...options,
        database: { default: 'mysql', connection: { url: 'mysql://localhost/x' } },
      }),
    ).rejects.toThrow(/flat config\/database.ts/)
    // A flat MySQL section on a port nobody listens on: the connection error, never memory.
    const port = await closedPort()
    for (const engine of ['mysql', 'mariadb'])
      await expect(
        createAppIdentity({
          ...options,
          database: { default: engine, host: '127.0.0.1', port, database: 'app', username: 'root' },
          env: { DB_PASSWORD: 'unused-test-value' }, // trufflehog:ignore
        }),
      ).rejects.toThrow()
    // No APP_KEY: refused before any connection is opened.
    await expect(
      createAppIdentity({
        ...options,
        appKey: '',
        database: { default: 'mysql', host: '127.0.0.1', port, database: 'app' },
      }),
    ).rejects.toThrow(/APP_KEY/)
  })

  test('the DB_* values come from the environment the app booted with, not process.env (N-02)', async () => {
    // A MySQL URL with a PostgreSQL engine is refused by the framework's reader, naming DB_URL:
    // proof that the value in `env` (the framework's .env) reached it, while process.env has none.
    expect(process.env['DB_URL']).toBeUndefined()
    await expect(
      createAppIdentity({
        ...base,
        auth: {},
        appKey: APP_KEY,
        environment: 'local',
        database: { default: 'pgsql', host: '127.0.0.1', database: 'app' },
        env: { DB_URL: 'mysql://root@127.0.0.1:1/app' },
      }),
    ).rejects.toThrow(/DB_URL is a MySQL\/MariaDB URL/)
  })

  test('SQLite: needs APP_KEY and the migrated tables, then persists in the app database file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sv-auth-sqlite-'))
    const database = { default: 'sqlite', connection: { filename: 'app.sqlite' } }
    try {
      await expect(
        createAppIdentity({ ...base, auth: {}, database, root: dir, appKey: '' }),
      ).rejects.toThrow(/APP_KEY/)
      await expect(
        createAppIdentity({ ...base, auth: {}, database, root: dir, appKey: APP_KEY }),
      ).rejects.toThrow(/do not exist yet/)
      // `node strut migrate` ran the skeleton's users migration and auth's migrations.
      sqliteWithAuthSchema(join(dir, 'app.sqlite')).close()
      const id = await createAppIdentity({
        ...base,
        auth: {},
        database,
        root: dir,
        appKey: APP_KEY,
      })
      try {
        expect([id.driver, id.dialect, id.engine.name]).toEqual(['database', 'sqlite', 'native'])
        expect(await id.tablesMissing?.()).toBe(false)
        // The native engine never generates DDL: the tables are the app's migrations.
        expect(id.compileMigrations).toBeUndefined()
        const created = await id.engine.createUserAsSystem({
          email: 'ada@acme.test',
          password: 'a long enough password',
          name: 'Ada',
        })
        expect(created.ok).toBe(true)
      } finally {
        await id.close()
      }
      // A second boot on the same file sees the account (persistent).
      const again = await createAppIdentity({
        ...base,
        auth: {},
        database,
        root: dir,
        appKey: APP_KEY,
      })
      try {
        const found = await again.engine.findUserAsSystem({ email: 'ada@acme.test' })
        expect(found.ok ? found.value?.name : null).toBe('Ada')
      } finally {
        await again.close()
      }
      expect(
        sqliteFileFrom({ default: 'sqlite', connection: { url: ':memory:' } }, dir),
      ).toBeUndefined()
      expect(sqliteFileFrom({ default: 'sqlite' }, dir)).toBe(join(dir, 'database/database.sqlite'))
      // The skeleton's config/database.ts: a flat `database` key holds the SQLite file.
      expect(sqliteFileFrom({ default: 'sqlite', database: 'database/app.sqlite' }, dir)).toBe(
        join(dir, 'database/app.sqlite'),
      )
      await expect(
        createAppIdentity({
          ...base,
          auth: {},
          database: { default: 'sqlite', connection: { filename: ':memory:' } },
          appKey: APP_KEY,
        }),
      ).rejects.toThrow(/needs a database file/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('database on PostgreSQL needs a 32+ character secret and a reachable database', async () => {
    const pg = {
      default: 'postgres',
      connection: { host: '127.0.0.1', port: 1, user: 'u', database: 'd' },
    }
    // Native (the default): APP_KEY is required; the deprecated adapter needs its secret.
    await expect(
      createAppIdentity({ ...base, auth: {}, database: pg, appKey: 'short' }),
    ).rejects.toBeInstanceOf(IdentitySetupError)
    await expect(
      createAppIdentity({
        ...base,
        auth: { identity: 'better-auth', session: { driver: 'database' }, secret: 'short' },
        database: pg,
      }),
    ).rejects.toBeInstanceOf(IdentitySetupError)
    await expect(
      createAppIdentity({
        ...base,
        auth: { identity: 'better-auth', session: { driver: 'memory' }, secret: SECRET },
        database: pg,
      }),
    ).rejects.toThrow(/only with session.driver "database"/)
    await expect(
      createAppIdentity({ ...base, auth: { identity: 'better-auth', secret: SECRET } }),
    ).rejects.toThrow(/needs PostgreSQL/)
    // Nothing listens on port 1: the boot fails (and the pool is closed) instead of hanging.
    await expect(
      createAppIdentity({ ...base, auth: {}, database: pg, appKey: APP_KEY }),
    ).rejects.toMatchObject({ code: 'ECONNREFUSED' })
    await expect(
      createAppIdentity({
        ...base,
        auth: { identity: 'better-auth', session: { driver: 'database' }, secret: SECRET },
        database: pg,
      }),
    ).rejects.toMatchObject({ code: 'ECONNREFUSED' })
    // The first import of better-auth in a process can take 20+ s on a cold or busy machine.
  }, 120_000)

  test('a database that accepts connections but never answers fails the boot instead of hanging', async () => {
    // A black-holed or wedged server: TCP connects, the PostgreSQL handshake never completes.
    const sockets = new Set<Socket>()
    const silent = createServer((socket) => {
      sockets.add(socket)
      socket.on('error', () => undefined)
    })
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve))
    const { port } = silent.address() as AddressInfo
    await import('../src/identity/better-auth.ts') // keep the slow first import out of the timing
    try {
      const outcome = await Promise.race([
        createAppIdentity({
          ...base,
          auth: { session: { driver: 'database' } },
          appKey: APP_KEY,
          database: { default: 'postgres', connection: { host: '127.0.0.1', port, user: 'u' } },
        }).then(
          () => 'booted',
          () => 'failed',
        ),
        new Promise((resolve) => setTimeout(() => resolve('hung'), 30_000)),
      ])
      expect(outcome).toBe('failed')
    } finally {
      for (const socket of sockets) socket.destroy()
      await new Promise((resolve) => silent.close(resolve))
    }
  }, 120_000)

  test('pool options follow config/database.ts; ssl: true verifies certificates', () => {
    expect(isPostgres({ default: 'azure-postgres' })).toBe(true)
    expect(isPostgres({ connection: { driver: 'postgres' } })).toBe(true)
    expect(isPostgres({ default: 'sqlite' })).toBe(false)
    expect(
      poolOptionsFrom({
        connection: {
          host: 'db',
          port: '5433',
          database: 'app',
          user: 'u',
          password: 'p',
          ssl: true,
          pool: { max: 50 },
        },
      }),
    ).toEqual({
      host: 'db',
      port: 5433,
      database: 'app',
      user: 'u',
      password: 'p',
      ssl: { rejectUnauthorized: true },
      max: 5,
      application_name: 'strutvane-auth',
      connectionTimeoutMillis: 10_000,
    })
    expect(
      poolOptionsFrom({
        connection: { url: 'postgres://x/y', ssl: { rejectUnauthorized: false } },
      }),
    ).toMatchObject({
      connectionString: 'postgres://x/y',
      ssl: { rejectUnauthorized: false },
    })
  })
})

describe('admin API and commands without a persistent store', () => {
  test('openIdentityAdmin refuses memory unless allowed; ensure* are idempotent', async () => {
    const root = await project({
      'config/auth.ts':
        'export default { roles: { owner: {}, member: { scope: "tenant" }, viewer: { scope: "tenant" } } }\n',
    })
    await expect(openIdentityAdmin({ root })).rejects.toBeInstanceOf(IdentitySetupError)
    const idp = await openIdentityAdmin({ root, allowMemory: true })
    try {
      const u = await idp.ensureUser({
        email: 'o@acme.test',
        name: 'O',
        password: 'long-enough-password',
      })
      expect(
        await idp.ensureUser({ email: 'O@ACME.test', name: 'x', password: 'whatever-password' }),
      ).toEqual(u)
      const t = await idp.ensureTenant({ name: 'Acme', slug: 'acme', ownerEmail: 'o@acme.test' })
      expect(
        await idp.ensureTenant({ name: 'Acme', slug: 'acme', ownerEmail: 'o@acme.test' }),
      ).toEqual(t)
      // The owner is the tenant's only admin: demoting them is refused (last-admin guard).
      await expect(
        idp.setMember({ tenant: t.tenantId, email: 'o@acme.test', role: 'member' }),
      ).rejects.toBeInstanceOf(IdentityAdminError)
      await idp.ensureUser({ email: 'm@acme.test', name: 'M', password: 'long-enough-password' })
      await idp.setMember({ tenant: t.tenantId, email: 'm@acme.test', role: 'viewer' })
      await idp.setMember({ tenant: 'acme', email: 'm@acme.test', role: 'member' })
      await expect(
        idp.setMember({ tenant: 'acme', email: 'nobody@acme.test', role: 'member' }),
      ).rejects.toBeInstanceOf(IdentityAdminError)
      await expect(
        idp.ensureTenant({ name: 'B', slug: 'b', ownerEmail: 'nobody@acme.test' }),
      ).rejects.toThrow(/no account/)
      await expect(
        idp.ensureUser({ email: 'w@acme.test', name: 'W', password: 'short' }),
      ).rejects.toMatchObject({ code: 'validation_failed' })
    } finally {
      await idp.close()
    }
  })

  test('loadAuthProject reads .env without overriding, and defaults', async () => {
    const root = await project({ '.env': 'SV_AUTH_TEST_VAR=from-file\n' })
    process.env['SV_AUTH_TEST_VAR'] = 'from-env'
    const p = await loadAuthProject(root)
    expect(process.env['SV_AUTH_TEST_VAR']).toBe('from-env')
    delete process.env['SV_AUTH_TEST_VAR']
    expect(p.appUrl).toBe('http://localhost:3000')
    expect(p.migrationsDirectory).toBe(join(root, 'database/migrations'))
  })

  test('commands: usage errors exit 2, setup problems 3, unreachable databases 5', async () => {
    const memory = await project({ 'config/auth.ts': 'export default {}\n' })
    expect((await run('auth:user:create', cli(memory).ctx))?.exitCode).toBe(2)
    expect(
      (
        await run(
          'auth:user:create',
          cli(memory, { email: 'a@b.test', name: 'A', 'password-env': 'SV_NOPE_UNSET' }).ctx,
        )
      )?.exitCode,
    ).toBe(2)
    process.env['SV_AUTH_PW'] = 'long-enough-password'
    expect(
      (
        await run(
          'auth:user:create',
          cli(memory, { email: 'a@b.test', name: 'A', 'password-env': 'SV_AUTH_PW' }).ctx,
        )
      )?.exitCode,
    ).toBe(3)
    delete process.env['SV_AUTH_PW']
    // The team commands run only with teams on (N-17; teams off: test/team-commands.test.ts).
    const teams = await project({
      'config/auth.ts': 'export default { features: { teams: true } }\n',
    })
    expect((await run('tenant:create', cli(teams).ctx))?.exitCode).toBe(2)
    expect(
      (await run('tenant:create', cli(teams, { name: 'A', slug: 'a', owner: 'a@b.test' }).ctx))
        ?.exitCode,
    ).toBe(3)
    expect((await run('tenant:member:add', cli(teams).ctx))?.exitCode).toBe(2)
    expect(
      (
        await run(
          'tenant:member:add',
          cli(teams, { tenant: 'a', email: 'a@b.test', role: 'member' }).ctx,
        )
      )?.exitCode,
    ).toBe(3)
    const down = await project({
      '.env': `APP_KEY=${APP_KEY}\n`,
      'config/auth.ts': `export default { session: { driver: 'database' }, features: { teams: true } }\n`,
      'config/database.ts':
        "export default { default: 'postgres', connection: { host: '127.0.0.1', port: 1, user: 'u', database: 'd' } }\n",
    })
    const r = cli(down)
    expect(
      (await run('tenant:create', cli(down, { name: 'A', slug: 'a', owner: 'a@b.test' }).ctx))
        ?.exitCode,
    ).toBe(5)
    process.env['SV_AUTH_PW'] = 'long-enough-password'
    expect(
      (
        await run(
          'auth:user:create',
          cli(down, { email: 'a@b.test', name: 'A', 'password-env': 'SV_AUTH_PW' }).ctx,
        )
      )?.exitCode,
    ).toBe(5)
    delete process.env['SV_AUTH_PW']
    // auth:migration needs no database: it only copies files (decision #2).
    expect((await run('auth:migration', r.ctx))?.exitCode).toBeUndefined()
    // The deprecated Better Auth adapter still compiles SQL, so it needs a database.
    const legacy = await project({
      '.env': `APP_KEY=${APP_KEY}\n`,
      'config/auth.ts': `export default { identity: 'better-auth' }\n`,
    })
    expect((await run('auth:migration', cli(legacy).ctx))?.exitCode).toBe(3)
  })

  test("auth:migration copies the shipped migrations once and never overwrites the app's copy", async () => {
    const root = await project({ 'config/auth.ts': 'export default {}\n' })
    const dir = join(root, 'database', 'migrations')
    const first = cli(root)
    expect((await run('auth:migration', first.ctx))?.data).toEqual({
      copied: AUTH_MIGRATIONS.map((f) => `database/migrations/${f}`),
      present: [],
    })
    expect(first.lines.join('\n')).toMatch(/node strut migrate/)
    // The app edits its copy; a second run leaves it alone.
    const edited = join(dir, AUTH_MIGRATIONS[0] ?? '')
    await writeFile(edited, '// mine\n')
    const again = cli(root)
    expect((await run('auth:migration', again.ctx))?.data).toEqual({
      copied: [],
      present: AUTH_MIGRATIONS.map((f) => `database/migrations/${f}`),
    })
    expect(again.lines.join('\n')).toMatch(/already in database\/migrations/)
    expect(await readFile(edited, 'utf8')).toBe('// mine\n')
  })

  test('migration files: timestamp names and framework breakpoints', () => {
    expect(migrationStamp(new Date('2026-11-14T08:30:05.123Z'))).toBe('20261114083005')
    expect(toMigrationFile(';\n', new Date())).toBeUndefined()
    const file = toMigrationFile(
      'create table "a" (x int);\n\ncreate index "i" on "a" (x);',
      new Date(0),
    )
    expect(file).toContain('-- strutvane:migration')
    expect(file).toContain(
      'create table if not exists "a" (x int);\n--> statement-breakpoint\ncreate index if not exists "i" on "a" (x);',
    )
  })
})

describe('tenant member endpoints (native engine)', () => {
  test('owners invite, change and remove members; others cannot; the last owner stays', async () => {
    const root = await project({})
    const mails: AuthMail[] = []
    const app = createApp({
      config: {
        app: { root, url: 'http://localhost:3000' },
        api: { prefix: '/api', version: 'v1' },
        auth: {
          registration: true,
          roles: {
            owner: { permissions: ['*'] },
            member: { scope: 'tenant', permissions: [] },
            viewer: { scope: 'tenant', permissions: [] },
          },
        },
        tenancy: { enabled: true },
      },
      providers: [createAuthProvider()],
    })
    app.container.value(AuthMailerToken, { send: async (m) => void mails.push(m) })
    await app.boot()
    const hooks = app.make(HooksToken)
    const send = async (method: string, path: string, cookie?: string, body?: unknown) =>
      (await hooks.run('http.onRequest', {
        request: new Request(`http://localhost:3000/api/v1/auth${path}`, {
          method,
          headers: {
            origin: 'http://localhost:3000',
            ...(cookie ? { cookie } : {}),
            ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          },
          ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        }),
        actor: null,
        tenant: undefined,
        clientAddress: '127.0.0.1',
      })) as { actor: Actor | null; response: Response }
    const cookie = (r: Response) => (r.headers.get('set-cookie') ?? '').split(';')[0] ?? ''
    const signUp = async (email: string) =>
      cookie(
        (
          await send('POST', '/sign-up', undefined, {
            email,
            password: 'long-enough-password',
            name: email,
          })
        ).response,
      )
    const owner = await signUp('owner@acme.test')
    const other = await signUp('other@acme.test')
    const created = await send('POST', '/tenants', owner, { name: 'Acme', slug: 'acme' })
    const ownerCookie = cookie(created.response)
    const { tenantId } = (await created.response.json()) as { tenantId: string }
    const path = `/tenants/${tenantId}/members`
    const invited = await send('POST', path, ownerCookie, {
      email: 'other@acme.test',
      role: 'viewer',
    })
    expect(invited.response.status).toBe(202)
    // An address without an account gets the very same answer (only the echoed address differs),
    // and no answer carries a name.
    const ghost = await send('POST', path, ownerCookie, {
      email: 'ghost@acme.test',
      role: 'viewer',
    })
    const shape = async (r: Response, email: string) =>
      `${r.status} ${r.headers.get('content-type')} ${(await r.text()).replace(email, '<email>').replace(/\d{13}/, '<time>')}`
    const existingShape = await shape(invited.response, 'other@acme.test')
    expect(existingShape).toBe(await shape(ghost.response, 'ghost@acme.test'))
    expect(existingShape).not.toMatch(/name/i)
    expect(
      (
        await send('POST', path, ownerCookie, {
          email: 'other@acme.test',
          role: 'admin',
        })
      ).response.status,
    ).toBe(422)
    expect(
      (await send('POST', path, ownerCookie, { email: 'other@acme.test', role: 'nope' })).response
        .status,
    ).toBe(422)
    // Not a member until the invitee accepts.
    const before = (await (await send('GET', path, ownerCookie)).response.json()) as {
      data: unknown[]
    }
    expect(before.data).toHaveLength(1)
    await new Promise((r) => setTimeout(r, 20))
    const mail = mails.find((m) => m.kind === 'team-invitation' && m.to === 'other@acme.test')
    const token = mail && 'url' in mail ? (mail.url.split('/').at(-1) ?? '') : ''
    const accepted = await send('POST', '/team-invitations/accept', other, { token })
    expect(accepted.response.status).toBe(200)
    // Accepting rotates the invitee's session id.
    const otherNow = cookie(accepted.response)
    const roster = (await (await send('GET', path, ownerCookie)).response.json()) as {
      data: { userId: string; email: string; roles: string[] }[]
    }
    expect(roster.data.map((m) => `${m.email}:${m.roles.join()}`).sort()).toEqual([
      'other@acme.test:viewer',
      'owner@acme.test:owner',
    ])
    // A viewer of the tenant and a malformed tenant id are both refused alike.
    expect((await send('GET', path, otherNow)).response.status).toBe(403)
    expect((await send('GET', '/tenants/not-a-uuid/members', ownerCookie)).response.status).toBe(
      403,
    )
    expect((await send('PATCH', path, ownerCookie, {})).response.status).toBe(404)
    const self = roster.data.find((m) => m.email === 'owner@acme.test')?.userId as string
    const otherId = roster.data.find((m) => m.email === 'other@acme.test')?.userId as string
    // Role changes go through the team route (owners only; the atomic last-owner guard).
    expect(
      (await send('PUT', `/teams/${tenantId}/members/${otherId}`, ownerCookie, { role: 'member' }))
        .response.status,
    ).toBe(204)
    expect((await send('DELETE', `${path}/${self}`, ownerCookie)).response.status).toBe(422)
    expect(
      (await send('DELETE', `${path}/00000000-0000-4000-8000-000000000000`, ownerCookie)).response
        .status,
    ).toBe(404)
    expect((await send('DELETE', `${path}/${otherId}`, ownerCookie)).response.status).toBe(204)
    await app.shutdown()
  })
})
