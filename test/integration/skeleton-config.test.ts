/**
 * A new app on PostgreSQL 18, configured exactly as the skeleton ships it: `config/app.ts` and
 * `config/database.ts` are the framework's `defineConfig((env) => …)` definitions, the server and
 * credentials are `DB_*` keys in `.env`, and the password is never in the config tree.
 *
 * Regression (2026-11-30): auth read those files as plain objects, saw no engine and kept
 * accounts in memory, so `node strut auth:user:create` failed and sign-in answered 401. Here the
 * CLI creates the account in the app's database and the booted provider signs it in.
 */
import { copyFile, mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { Env } from '@strutvane/framework'
import type { Actor } from '@strutvane/framework/contracts'
import { createApp, HooksToken } from '@strutvane/framework/core'
import { Connection, pgDriver, replayInSandbox, runMigrations } from '@strutvane/framework/database'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import commands, { type AuthCommandContext } from '../../src/commands.ts'
import { createAuthProvider } from '../../src/provider.ts'
import { SKELETON_MIGRATIONS } from '../support/compile-auth-schema.ts'
import { writeSkeletonConfig } from '../support/skeleton-config.ts'
import { createDatabase, type TestDatabase } from './helpers.ts'

const APP = 'http://localhost:3000'
const APP_KEY = `base64:${Buffer.alloc(32, 9).toString('base64')}`
const PASSWORD = 'skeleton-user-password-for-tests'

let db: TestDatabase
let root: string
let dbEnv: Record<string, string>
const saved = { ...process.env }

beforeAll(async () => {
  db = await createDatabase()
  const url = new URL(db.url())
  dbEnv = {
    DB_CONNECTION: 'pgsql',
    DB_HOST: url.hostname,
    DB_PORT: url.port,
    DB_DATABASE: url.pathname.slice(1),
    DB_USERNAME: decodeURIComponent(url.username),
    DB_PASSWORD: decodeURIComponent(url.password),
    DB_SSLMODE: 'disable',
  }
  for (const key of Object.keys(process.env)) if (/^(?:DB_|APP_)/.test(key)) delete process.env[key]
  root = await mkdtemp(join(tmpdir(), 'sv-auth-skel-pg-'))
  writeSkeletonConfig(root, { connection: 'pgsql' })
  await writeFile(join(root, 'config/auth.ts'), 'export default {}\n')
  await writeFile(
    join(root, '.env'),
    Object.entries({ APP_ENV: 'local', APP_URL: APP, APP_KEY, ...dbEnv })
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  )
  await mkdir(join(root, 'database/migrations'), { recursive: true })
  for (const file of await readdir(SKELETON_MIGRATIONS))
    await copyFile(new URL(file, SKELETON_MIGRATIONS), join(root, 'database/migrations', file))
  process.env['SV_SKELETON_PASSWORD'] = PASSWORD
})

afterAll(async () => {
  for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key]
  Object.assign(process.env, saved)
  await db?.drop()
  if (root) await rm(root, { recursive: true, force: true })
})

function cli(flags: Record<string, string> = {}) {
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

describe('a skeleton app on PostgreSQL', () => {
  test('auth:migration + migrate, then auth:user:create writes to the app database', async () => {
    expect((await command('auth:migration').run(cli().ctx))?.exitCode).toBeUndefined()
    const replay = await replayInSandbox(join(root, 'database/migrations'), { timeoutMs: 120_000 })
    const connection = new Connection(pgDriver({ connectionString: db.url() }))
    try {
      await runMigrations(connection, replay)
    } finally {
      await connection.close()
    }
    const { ctx, lines } = cli({
      email: 'ada@acme.test',
      name: 'Ada',
      'password-env': 'SV_SKELETON_PASSWORD',
    })
    expect((await command('auth:user:create').run(ctx))?.exitCode, lines.join('\n')).toBe(undefined)
    const { rows } = await db.admin.query('SELECT name FROM users WHERE email = $1', [
      'ada@acme.test',
    ])
    expect(rows).toEqual([{ name: 'Ada' }])
  })

  test('the booted provider (config built like the framework builds it) signs the account in', async () => {
    const load = async (name: string): Promise<unknown> => {
      const file = pathToFileURL(join(root, 'config', `${name}.ts`)).href
      const definition = (await import(file)) as { default: { build(env: Env): unknown } }
      return definition.default.build(new Env(process.env))
    }
    const app = createApp({
      config: {
        app: { ...((await load('app')) as object), root },
        api: { prefix: '/api', version: 'v1' },
        auth: {},
        database: (await load('database')) as object,
      },
      providers: [createAuthProvider()],
    })
    await app.boot()
    try {
      const response = (await app.make(HooksToken).run('http.onRequest', {
        request: new Request(`${APP}/api/v1/auth/sign-in`, {
          method: 'POST',
          headers: { origin: APP, 'content-type': 'application/json' },
          body: JSON.stringify({ email: 'ada@acme.test', password: PASSWORD }),
        }),
        actor: null,
        tenant: undefined,
        clientAddress: '127.0.0.1',
      })) as { actor: Actor | null; response?: Response }
      expect(response.response?.status).toBe(200)
    } finally {
      await app.shutdown()
    }
  })
})
