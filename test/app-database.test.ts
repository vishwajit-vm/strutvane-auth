// Regression (2026-11-30, skeleton integration against framework 0.2.0-next.4): a new app from
// the skeleton with sign-in on could not create an account. `node strut auth:user:create` exited 3
// ("This app keeps accounts in memory …") on a SQLite app, so sign-in then answered 401.
//
// The class: auth must find the app's database (engine, file, server and credentials) from the
// config files every new app gets, on SQLite and PostgreSQL, both in the CLI and seeders (which
// read config/*.ts themselves) and in the booted provider. The skeleton's config files
// default-export the framework's `defineConfig((env) => ({ … }))`, a `{ build }` definition, and
// keep the password out of the config tree (DB_PASSWORD is read from the environment). Auth read
// them as plain objects, so it saw no engine and fell back to memory.
import { generateKeyPairSync } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { type AddressInfo, connect, createServer, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { Application, defineConfig, Env } from '@strutvane/framework'
import { createApp } from '@strutvane/framework/core'
import { Connection, sqliteDriver } from '@strutvane/framework/database'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { loadAuthProject, openIdentityAdmin } from '../src/admin.ts'
import commands, { type AuthCommandContext } from '../src/commands.ts'
import { createFirstAdmin } from '../src/first-admin.ts'
import {
  appDatabaseEnv,
  appDatabaseSettings,
  DATABASE_ENV_KEYS,
  poolOptionsFromSettings,
} from '../src/identity/app-database.ts'
import { createAppIdentity, IdentitySetupError } from '../src/identity/app-identity.ts'
import { createAuthProvider } from '../src/provider.ts'
import { browserRequest } from '../src/testing/helpers.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}`
const PASSWORD = 'a long enough password'

// Every test here owns DB_* and APP_* (loadAuthProject loads .env into process.env), and PG*
// (node-postgres reads PGSSLMODE, PGHOST, … as defaults), so a value from the developer's shell
// or from another test can never decide which database is used or how auth connects to it.
const OWNED = /^(?:DB_|APP_|PG)/
let saved: Record<string, string | undefined> = {}
const dirs: string[] = []
beforeEach(() => {
  saved = { ...process.env }
  for (const key of Object.keys(process.env)) if (OWNED.test(key)) delete process.env[key]
})
afterEach(() => {
  for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key]
  Object.assign(process.env, saved)
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

/** A new app as `npm create strutvane` renders it: the skeleton's config files and a `.env`. */
function skeletonApp(connection: 'sqlite' | 'pgsql', env: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-skel-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(join(root, 'config', 'auth.ts'), 'export default {}\n')
  writeFileSync(
    join(root, '.env'),
    Object.entries({ APP_KEY, ...env })
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  )
  return root
}

/** `config/database.ts` built the way the framework builds it at boot (the provider's view). */
async function builtDatabaseConfig(
  root: string,
  source: Record<string, string>,
): Promise<Record<string, unknown>> {
  const file = pathToFileURL(join(root, 'config', 'database.ts')).href
  const definition = (await import(file)) as {
    default: { build(env: Env): Record<string, unknown> }
  }
  return definition.default.build(new Env(source))
}

function cli(root: string, flags: Record<string, string>) {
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
const command = (name: string) => {
  const found = commands.find((c) => c.name === name)
  if (!found) throw new Error(name)
  return found
}

/** The real timer, kept before any test fakes timers (the helpers' bounded waits use it). */
const realSetTimeout = globalThis.setTimeout
const realClearTimeout = globalThis.clearTimeout

/** PostgreSQL's SSLRequest and GSSENCRequest codes: 8-byte messages a client may send first. */
const SSL_REQUEST = 80877103
const GSSENC_REQUEST = 80877104

/**
 * A PostgreSQL server that records who connects: the startup message's `user` and `database`,
 * and the password the client sends when asked for it in cleartext. Then it hangs up, so the
 * boot fails fast; what matters is where auth connected and with which credentials.
 *
 * An SSLRequest or GSSENCRequest (sent first by a client set up for TLS, for example through
 * `PGSSLMODE`) is answered with `N` (not supported), as a real server without TLS does, so it is
 * never mistaken for the startup message. `credentials()` waits for the first connection that sent
 * its password, so a test never reads a record that is still being filled.
 */
async function recordingPostgres() {
  type Seen = { user?: string | undefined; database?: string | undefined; password?: string }
  const seen: Seen[] = []
  const sockets = new Set<Socket>()
  let complete: ((record: Seen) => void) | undefined
  const firstComplete = new Promise<Seen>((resolve) => {
    complete = resolve
  })
  const server = createServer((socket) => {
    sockets.add(socket)
    socket.on('error', () => undefined)
    const record: Seen = {}
    seen.push(record)
    let buffer = Buffer.alloc(0)
    let started = false
    const readStartup = (): boolean => {
      if (buffer.length < 8 || buffer.length < buffer.readInt32BE(0)) return false
      const length = buffer.readInt32BE(0)
      const code = buffer.readInt32BE(4)
      if (length === 8 && (code === SSL_REQUEST || code === GSSENC_REQUEST)) {
        buffer = buffer.subarray(8)
        socket.write('N')
        return true
      }
      const fields = buffer.subarray(8, length).toString('utf8').split('\0')
      for (let i = 0; i + 1 < fields.length; i += 2) {
        if (fields[i] === 'user') record.user = fields[i + 1]
        if (fields[i] === 'database') record.database = fields[i + 1]
      }
      buffer = buffer.subarray(length)
      started = true
      // AuthenticationCleartextPassword: the client answers with its password.
      const ask = Buffer.alloc(9)
      ask.write('R', 0)
      ask.writeInt32BE(8, 1)
      ask.writeInt32BE(3, 5)
      socket.write(ask)
      return true
    }
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk])
      while (!started && readStartup()) {
        // An SSLRequest may arrive together with the startup message: read both.
      }
      if (!started || buffer.length < 5 || buffer.toString('utf8', 0, 1) !== 'p') return
      const length = buffer.readInt32BE(1)
      if (buffer.length < length + 1) return
      record.password = buffer.toString('utf8', 5, length + 1).replace(/\0$/, '')
      complete?.(record)
      socket.destroy()
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    port,
    seen,
    /** The first connection that sent a password, or a clear failure after `withinMs`. */
    credentials: async (withinMs = 15_000): Promise<Seen> => {
      let timer: ReturnType<typeof setTimeout> | undefined
      const timeout = new Promise<never>((_, reject) => {
        timer = realSetTimeout(
          () =>
            reject(
              new Error(
                `No client sent a password within ${withinMs} ms; connections seen: ${JSON.stringify(seen)}`,
              ),
            ),
          withinMs,
        )
      })
      try {
        return await Promise.race([firstComplete, timeout])
      } finally {
        realClearTimeout(timer)
      }
    },
    close: async () => {
      for (const socket of sockets) socket.destroy()
      await new Promise((resolve) => server.close(resolve))
    },
  }
}

/**
 * Runs `work` with `setTimeout`/`clearTimeout` faked, so node-postgres's connect timeout
 * (`CONNECT_TIMEOUT_MS`) cannot fire. The recording server runs in this same process: when a
 * loaded machine stalls the worker for longer than that timeout, the client used to give up
 * before the server had read its startup message, and the record stayed empty (`{}`). With the
 * timer faked, only the server's hang-up ends the connection, whatever the wall clock does.
 */
async function withoutConnectTimeout<T>(work: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  try {
    return await work()
  } finally {
    vi.useRealTimers()
  }
}

describe('the recording PostgreSQL server (test helper)', () => {
  // A client set up for TLS sends an 8-byte SSLRequest before its startup message. Read as a
  // startup message it gave an empty record; the server must answer `N` and read the startup next.
  test('answers an SSLRequest with N, then records the startup message and the password', async () => {
    const pg = await recordingPostgres()
    const socket = connect(pg.port, '127.0.0.1')
    try {
      await new Promise<void>((resolve, reject) => {
        socket.once('connect', resolve)
        socket.once('error', reject)
      })
      const replies: Buffer[] = []
      socket.on('data', (chunk: Buffer) => void replies.push(chunk))
      const sslRequest = Buffer.alloc(8)
      sslRequest.writeInt32BE(8, 0)
      sslRequest.writeInt32BE(SSL_REQUEST, 4)
      const params = Buffer.from('user\0shop_app\0database\0shop\0\0', 'utf8')
      const startup = Buffer.alloc(8 + params.length)
      startup.writeInt32BE(8 + params.length, 0)
      startup.writeInt32BE(196608, 4) // protocol 3.0
      params.copy(startup, 8)
      // Both in one write: the server must split them itself.
      socket.write(Buffer.concat([sslRequest, startup]))
      await expect.poll(() => Buffer.concat(replies).length).toBeGreaterThanOrEqual(10)
      expect(Buffer.concat(replies).toString('latin1', 0, 2)).toBe('NR')
      const secret = Buffer.from('shop-secret-from-env\0', 'utf8')
      const password = Buffer.alloc(5 + secret.length)
      password.write('p', 0)
      password.writeInt32BE(4 + secret.length, 1)
      secret.copy(password, 5)
      socket.write(password)
      expect(await pg.credentials()).toEqual({
        user: 'shop_app',
        database: 'shop',
        password: 'shop-secret-from-env',
      })
      expect(pg.seen).toHaveLength(1)
    } finally {
      socket.destroy()
      await pg.close()
    }
  })

  test('credentials() fails with what it saw when no client sends a password', async () => {
    const pg = await recordingPostgres()
    try {
      await expect(pg.credentials(50)).rejects.toThrow(/No client sent a password within 50 ms/)
    } finally {
      await pg.close()
    }
  })
})

describe('the app database from the skeleton config files (framework defineConfig)', () => {
  test('auth:user:create on a SQLite app persists the account in the app database file', async () => {
    const root = skeletonApp('sqlite', { DB_CONNECTION: 'sqlite' })
    // `node strut migrate` ran the skeleton's users migration and auth's migrations.
    sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
    process.env['SV_SKELETON_PASSWORD'] = PASSWORD
    const { ctx, lines } = cli(root, {
      email: 'ada@acme.test',
      name: 'Ada',
      'password-env': 'SV_SKELETON_PASSWORD',
    })
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(lines.join('\n')).toMatch(/Created ada@acme\.test/)
    // A second process (a seeder, the server) sees the account: it is in the file, not in memory.
    const admin = await openIdentityAdmin({ root })
    try {
      expect(admin.driver).toBe('database')
      const found = await admin.engine.findUserAsSystem({ email: 'ada@acme.test' })
      expect(found.ok ? found.value?.name : undefined).toBe('Ada')
    } finally {
      await admin.close()
    }
  })

  // Regression (2026-12-01 demo, create-strutvane 0.2.0-next.5 + auth 0.2.0-next.4): the seeder's
  // first admin got a one-time password that was never shown, and the app pointed at a command
  // that did not exist, so nobody could sign in. auth:user:password sets it on the same database.
  test('the first admin with an unseen one-time password: auth:user:password, then sign-in works', async () => {
    const root = skeletonApp('sqlite', { DB_CONNECTION: 'sqlite', APP_ENV: 'local' })
    const file = join(root, 'database', 'database.sqlite')
    sqliteWithAuthSchema(file).close()
    // What the skeleton's seeder does: no password given, so a one-time one nobody sees.
    const connection = new Connection(sqliteDriver(file))
    try {
      const admin = await createFirstAdmin(connection, { email: 'owner@acme.test' })
      expect(admin.oneTimePassword).toBeDefined()
    } finally {
      await connection.close()
    }
    process.env['SV_SKELETON_PASSWORD'] = PASSWORD
    const { ctx, lines } = cli(root, { 'password-env': 'SV_SKELETON_PASSWORD' })
    const result = await command('auth:user:password').run({
      ...ctx,
      args: { email: 'owner@acme.test' },
    })
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(lines.join('\n')).toMatch(/Password set for owner@acme\.test/)
    const idp = await openIdentityAdmin({ root })
    try {
      const signedIn = await idp.engine.signIn(
        { email: 'owner@acme.test', password: PASSWORD },
        browserRequest('http://localhost:3000', { method: 'POST' }),
      )
      expect(signedIn.ok && signedIn.value.actor.roles).toEqual(['admin'])
    } finally {
      await idp.close()
    }
  })

  test('loadAuthProject builds defineConfig files: engine, file, app URL and environment', async () => {
    const root = skeletonApp('sqlite', {
      APP_URL: 'https://shop.example.com',
      APP_ENV: 'local',
      DB_DATABASE: 'database/shop.sqlite',
    })
    const project = await loadAuthProject(root)
    expect(project.appUrl).toBe('https://shop.example.com')
    expect(project.environment).toBe('local')
    expect(project.database).toMatchObject({
      default: 'sqlite',
      database: 'database/shop.sqlite',
    })
    const settings = await appDatabaseSettings(project.database, {
      root,
      environment: project.environment,
    })
    expect(settings).toMatchObject({
      connection: 'sqlite',
      filename: join(root, 'database', 'shop.sqlite'),
    })
  })

  test('APP_ENV=testing uses DB_TEST_DATABASE, like the framework, so tests never touch local data', async () => {
    const root = skeletonApp('sqlite', {
      APP_ENV: 'testing',
      DB_DATABASE: 'database/local.sqlite',
      DB_TEST_DATABASE: 'database/testing.sqlite',
    })
    const project = await loadAuthProject(root)
    expect(
      (await appDatabaseSettings(project.database, { root, environment: project.environment }))
        ?.filename,
    ).toBe(join(root, 'database', 'testing.sqlite'))
    expect(
      (await appDatabaseSettings(project.database, { root, environment: 'local' }))?.filename,
    ).toBe(join(root, 'database', 'local.sqlite'))
  })

  test('PostgreSQL in the CLI: auth connects where .env says, with DB_PASSWORD', async () => {
    const pg = await recordingPostgres()
    try {
      const root = skeletonApp('pgsql', {
        DB_CONNECTION: 'pgsql',
        DB_HOST: '127.0.0.1',
        DB_PORT: String(pg.port),
        DB_DATABASE: 'shop',
        DB_USERNAME: 'shop_app',
        DB_PASSWORD: 'shop-secret-from-env',
      })
      process.env['SV_SKELETON_PASSWORD'] = PASSWORD
      const { ctx } = cli(root, {
        email: 'ada@acme.test',
        name: 'Ada',
        'password-env': 'SV_SKELETON_PASSWORD',
      })
      // The recording server hangs up after the password, so the command fails; it must have
      // tried the app's own server, database, role and password (never memory, never defaults).
      await withoutConnectTimeout(() =>
        Promise.resolve(command('auth:user:create').run(ctx)).catch(() => undefined),
      )
      expect(await pg.credentials()).toEqual({
        user: 'shop_app',
        database: 'shop',
        password: 'shop-secret-from-env',
      })
    } finally {
      await pg.close()
    }
  })

  test('PostgreSQL in the provider: the built config tree plus DB_PASSWORD reach the database', async () => {
    const pg = await recordingPostgres()
    try {
      const env = {
        DB_CONNECTION: 'pgsql',
        DB_HOST: '127.0.0.1',
        DB_PORT: String(pg.port),
        DB_DATABASE: 'shop',
        DB_USERNAME: 'shop_app',
      }
      const root = skeletonApp('pgsql', env)
      process.env['DB_PASSWORD'] = 'shop-secret-from-env'
      const database = await builtDatabaseConfig(root, env)
      // The framework keeps the password out of the tree.
      expect(database).not.toHaveProperty('password')
      const app = createApp({
        config: {
          app: { root, url: 'http://localhost:3000', env: 'local', key: APP_KEY },
          auth: {},
          database,
        },
        providers: [createAuthProvider()],
      })
      await withoutConnectTimeout(() => expect(app.boot()).rejects.toThrow())
      expect(await pg.credentials()).toEqual({
        user: 'shop_app',
        database: 'shop',
        password: 'shop-secret-from-env',
      })
    } finally {
      await pg.close()
    }
  })

  test('SQLite in the provider: the built config tree selects the persistent store', async () => {
    const env = { DB_CONNECTION: 'sqlite', DB_DATABASE: 'database/app.sqlite' }
    const root = skeletonApp('sqlite', env)
    sqliteWithAuthSchema(join(root, 'database', 'app.sqlite')).close()
    const identity = await createAppIdentity({
      auth: {},
      appUrl: 'http://localhost:3000',
      root,
      appKey: APP_KEY,
      environment: 'local',
      database: await builtDatabaseConfig(root, env),
      logger: { warn: () => undefined, error: () => undefined },
      deliverPasswordReset: async () => undefined,
    })
    try {
      expect([identity.driver, identity.dialect]).toEqual(['database', 'sqlite'])
    } finally {
      await identity.close()
    }
  })

  test('the framework settings: config over .env, secrets from the environment, TLS mapped', async () => {
    const section = {
      default: 'pgsql',
      host: 'db.internal',
      port: '6543',
      database: 'shop',
      username: 'shop_app',
      sslmode: 'verify-full',
    }
    const merged = appDatabaseEnv(
      section,
      { DB_HOST: 'ignored-config-wins', DB_PASSWORD: 'p' },
      'local',
    )
    expect(merged).toMatchObject({
      DB_CONNECTION: 'pgsql',
      DB_HOST: 'db.internal',
      DB_PORT: '6543',
      DB_PASSWORD: 'p',
      DB_SSLMODE: 'verify-full',
      APP_ENV: 'local',
    })
    const settings = await appDatabaseSettings(section, {
      root: tmpdir(),
      environment: 'local',
      env: { DB_PASSWORD: 'p' },
    })
    expect(settings && poolOptionsFromSettings(settings)).toEqual({
      host: 'db.internal',
      port: 6543,
      database: 'shop',
      user: 'shop_app',
      password: 'p',
      ssl: { rejectUnauthorized: true },
      max: 5,
      application_name: 'strutvane-auth',
      connectionTimeoutMillis: 10_000,
    })
    // DB_URL (environment only) wins over the separate keys; `require` encrypts without verifying.
    const exampleUrl = 'postgres://u:pw@db.internal/x' // trufflehog:ignore
    const viaUrl = await appDatabaseSettings(
      { default: 'pgsql', sslmode: 'require' },
      { root: tmpdir(), environment: 'local', env: { DB_URL: exampleUrl } },
    )
    expect(viaUrl && poolOptionsFromSettings(viaUrl)).toMatchObject({
      connectionString: exampleUrl,
      ssl: { rejectUnauthorized: false },
    })
    expect(viaUrl && poolOptionsFromSettings(viaUrl)).not.toHaveProperty('host')
  })

  test('a wrong DB_* value fails closed, naming the key and never echoing a secret', async () => {
    const attempt = appDatabaseSettings(
      { default: 'pgsql', port: 'not-a-port' },
      { root: tmpdir(), environment: 'local', env: { DB_PASSWORD: 'hunter2-secret' } },
    )
    await expect(attempt).rejects.toBeInstanceOf(IdentitySetupError)
    await expect(attempt).rejects.toThrow(/DB_PORT/)
    await expect(attempt).rejects.not.toThrow(/hunter2-secret/)
    // In production a remote server without TLS is refused, as the framework refuses it.
    await expect(
      appDatabaseSettings(
        { default: 'pgsql', host: 'db.example.com', sslmode: 'disable' },
        { root: tmpdir(), environment: 'production', env: {} },
      ),
    ).rejects.toThrow(/DB_SSLMODE/)
  })

  test('a config/database.ts with a wrong DB_CONNECTION stops the CLI with the key named', async () => {
    const root = skeletonApp('sqlite', { DB_CONNECTION: 'oracle' })
    await expect(loadAuthProject(root)).rejects.toThrow(/DB_CONNECTION/)
    await expect(loadAuthProject(root)).rejects.toBeInstanceOf(IdentitySetupError)
  })
})

// Acceptance 2026-12-13 N-02: on PostgreSQL with a password, the app never booted. The framework
// reads `.env` without copying it into `process.env`, and auth read DB_PASSWORD from
// `process.env` alone, so its pool connected without a password. The class: every DB_* value the
// framework connects with must reach auth's connection, through the framework's own `app.env()`.
describe('N-02: auth connects with the environment the framework booted with', () => {
  test("DATABASE_ENV_KEYS lists every key the framework's databaseSettings reads", async () => {
    const { databaseSettings } = await import('@strutvane/framework/database')
    const read = new Set<string>()
    const recording = (values: Record<string, string>): Record<string, string> =>
      new Proxy(values, {
        get(target, key) {
          if (typeof key === 'string') read.add(key)
          return Reflect.get(target, key)
        },
        getOwnPropertyDescriptor(target, key) {
          if (typeof key === 'string') read.add(key)
          return Reflect.getOwnPropertyDescriptor(target, key)
        },
        has(target, key) {
          if (typeof key === 'string') read.add(key)
          return Reflect.has(target, key)
        },
      })
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-keys-'))
    dirs.push(root)
    const shapes: Record<string, string>[] = [
      {
        APP_ENV: 'production',
        DB_CONNECTION: 'pgsql',
        DB_HOST: 'db.internal',
        DB_SSLMODE: 'require',
      },
      { APP_ENV: 'local', DB_CONNECTION: 'mysql', DB_URL: 'mysql://u:p@127.0.0.1:3306/app' }, // trufflehog:ignore
      { APP_ENV: 'local', DB_CONNECTION: 'mariadb', DB_SOCKET: '/tmp/mysql.sock' },
      { APP_ENV: 'local', DB_CONNECTION: 'sqlite', DB_DATABASE: 'app.sqlite' },
    ]
    for (const shape of shapes) {
      try {
        databaseSettings(recording(shape), root)
      } catch {
        // A refused shape still shows which keys were read.
      }
    }
    const missing = [...read].filter(
      (k) => /^(?:DB_|APP_)/.test(k) && !DATABASE_ENV_KEYS.includes(k),
    )
    expect(missing).toEqual([])
    expect(read.has('DB_PASSWORD')).toBe(true)
  })

  // Framework 0.6 (RFC-0007 amendment 1): a MySQL 8 sign-in without TLS needs the server's RSA
  // public key, which mysql2 3.26+ fetches only when the app says so. Auth opens MySQL through the
  // framework's `openDatabase(settings)`, so the keys must reach `databaseSettings` from the app's
  // environment, or auth's connection would be refused where the app's own one signs in.
  test('MySQL public-key keys from the app environment reach the settings auth connects with', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-pubkey-'))
    dirs.push(root)
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
    writeFileSync(join(root, 'mysql-public.pem'), pem)
    const section = { default: 'mysql', host: '127.0.0.1', database: 'app', username: 'app' }
    const env = { DB_SERVER_PUBLIC_KEY: 'mysql-public.pem', DB_ALLOW_PUBLIC_KEY_RETRIEVAL: 'true' }
    expect(process.env['DB_SERVER_PUBLIC_KEY']).toBeUndefined()
    const settings = await appDatabaseSettings(section, { root, environment: 'local', env })
    // The file resolves against the project root, exactly as the framework resolves it.
    expect(settings.serverPublicKey).toBe(pem)
    expect(settings.allowPublicKeyRetrieval).toBe(true)
    // Neither key is set: nothing is pinned and mysql2 keeps retrieval off.
    const plain = await appDatabaseSettings(section, { root, environment: 'local', env: {} })
    expect(plain).not.toHaveProperty('serverPublicKey')
    expect(plain).not.toHaveProperty('allowPublicKeyRetrieval')
    // A private key in the file fails closed, naming the key and never echoing the file's text.
    const secret = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    writeFileSync(join(root, 'wrong.pem'), secret)
    const wrong = appDatabaseSettings(section, {
      root,
      environment: 'local',
      env: { DB_SERVER_PUBLIC_KEY: 'wrong.pem' },
    })
    await expect(wrong).rejects.toBeInstanceOf(IdentitySetupError)
    await expect(wrong).rejects.toThrow(/DB_SERVER_PUBLIC_KEY/)
    await expect(wrong).rejects.not.toThrow(/PRIVATE KEY-----\n[A-Za-z0-9+/]/)
  })

  test('a framework Application whose DB_* values are only in .env: auth reads them there', async () => {
    // DB_URL (a secret: never in the config tree) contradicts DB_CONNECTION on purpose, so the
    // framework's reader refuses it at auth's boot without any server: proof that the value in
    // .env reached auth although process.env does not hold it.
    const root = skeletonApp('pgsql', {
      APP_ENV: 'local',
      APP_URL: 'http://localhost:3000',
      DB_URL: 'mysql://root@127.0.0.1:1/app',
    })
    expect(process.env['DB_URL']).toBeUndefined()
    type Definition = ReturnType<typeof defineConfig>
    const load = async (name: string): Promise<Definition> =>
      (
        (await import(pathToFileURL(join(root, 'config', `${name}.ts`)).href)) as {
          default: Definition
        }
      ).default
    const app = Application.configure({ basePath: root })
      .withConfig({
        app: await load('app'),
        database: await load('database'),
        auth: defineConfig(() => ({})),
      })
      .withProviders([createAuthProvider()])
      .create()
    try {
      await expect(app.boot()).rejects.toThrow(/the database settings are not valid: DB_URL/)
      expect(process.env['DB_URL']).toBeUndefined()
    } finally {
      await app.shutdown().catch(() => undefined)
    }
  })
})
