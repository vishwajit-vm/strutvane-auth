/**
 * `node strut auth:kit` (RFC-0030 §2) on a new app's real config files (the skeleton's
 * `defineConfig` files, SQLite, migrated): status, upgrade, idempotence, and a downgrade that
 * fails closed (counts first, refuses what must be refused, needs a confirmation, revokes API
 * tokens, keeps every other stored credential). Through the same command object the CLI runs.
 */
import { EventEmitter } from 'node:events'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import commands, { type AuthCommandContext } from '../src/commands.ts'
import type { AuthEvent } from '../src/engine/ports/events.ts'
import { sqliteAuthStore } from '../src/engine/store/sqlite.ts'
import type { CommandPorts } from '../src/identity/app-ports.ts'
import { authConfigSource } from '../src/install.ts'
import { createKitCommand, writtenFeatures } from '../src/kit-command.ts'
import { readKitSource } from '../src/kit-source.ts'
import { type AuthKitName, kitFeatures } from '../src/kits.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 9).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'a long enough password for kits' // trufflehog:ignore
const ADA = 'ada@acme.test'
const BO = 'bo@acme.test'

const OWNED = /^(?:DB_|APP_)/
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

/** A new SQLite app on `kit`, migrated, with one password account (Ada). */
async function app(
  kit: AuthKitName,
  source = authConfigSource(kit),
  accounts = true,
): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-kit-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database', 'migrations'), { recursive: true })
  writeFileSync(join(root, 'config', 'auth.ts'), source)
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=http://localhost:3000\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  if (!accounts) return root
  const idp = await openIdentityAdmin({ root })
  try {
    await idp.ensureUser({ email: ADA, name: 'Ada', password: PASSWORD })
  } finally {
    await idp.close()
  }
  return root
}

/** Run a store operation on the app's database directly (state the admin API cannot make). */
async function withStore<T>(
  root: string,
  fn: (s: ReturnType<typeof sqliteAuthStore>, db: DatabaseSync) => Promise<T>,
): Promise<T> {
  const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
  try {
    return await fn(sqliteAuthStore(db), db)
  } finally {
    db.close()
  }
}

/** Bo: an account whose only way in is a passkey. */
async function passkeyOnlyUser(root: string): Promise<void> {
  await withStore(root, async (s) => {
    const bo = await s.createUser({
      id: '00000000-0000-4000-8000-0000000000b0',
      email: BO,
      name: 'Bo',
      passwordHash: null,
      emailVerifiedAt: null,
      twoFactorSecret: null,
      twoFactorConfirmedAt: null,
      twoFactorLastStep: null,
      currentTeamId: null,
      createdAt: 1,
    })
    if (bo === undefined) throw new Error('Bo was not created')
    await s.addPasskey({
      id: 'pk-bo',
      userId: bo.id,
      name: 'laptop',
      credentialId: 'cred-bo',
      publicKey: 'k',
      counter: 0,
      transports: [],
      backedUp: false,
      createdAt: 1,
      lastUsedAt: null,
    })
  })
}

/** Ada with confirmed two-factor sign-in and one passkey (she keeps her password). */
async function adaWithSecondFactor(root: string): Promise<void> {
  await withStore(root, async (s) => {
    const ada = await s.findUserByEmail(ADA)
    if (ada === undefined) throw new Error('no Ada')
    await s.updateUser(ada.id, { twoFactorSecret: 'encrypted', twoFactorConfirmedAt: 2 })
    await s.addPasskey({
      id: 'pk-ada',
      userId: ada.id,
      name: 'phone',
      credentialId: 'cred-ada',
      publicKey: 'k',
      counter: 0,
      transports: [],
      backedUp: false,
      createdAt: 1,
      lastUsedAt: null,
    })
  })
}

function count(root: string, table: string): number {
  const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
  try {
    return Number((db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n)
  } finally {
    db.close()
  }
}

function cli(
  root: string,
  kit: string | undefined,
  flags: Record<string, string | boolean> = {},
  globals: { interactive?: boolean } = { interactive: false },
) {
  const lines: string[] = []
  const ctx: AuthCommandContext = {
    flags,
    ...(kit === undefined ? {} : { args: { kit } }),
    globals,
    requireProject: () => ({ root }),
    out: {
      line: (t = '') => void lines.push(t),
      success: (t) => void lines.push(t),
      info: (t) => void lines.push(t),
      warn: (t) => void lines.push(t),
    },
  }
  return { ctx, lines, text: () => lines.join('\n') }
}

/** The registered command (wrapped by `guarded`, as the CLI gets it). */
const registered = () => {
  const found = commands.find((c) => c.name === 'auth:kit')
  if (!found) throw new Error('auth:kit is not registered')
  return found
}

const run = async (root: string, kit?: string, flags: Record<string, string | boolean> = {}) => {
  // Each CLI run is a new process, so it imports config/auth.ts fresh. One test process caches
  // the module by its path, so the run happens in a copy at a new path, copied back after.
  const copy = mkdtempSync(join(tmpdir(), 'sv-auth-kit-run-'))
  dirs.push(copy)
  cpSync(root, copy, { recursive: true })
  const c = cli(copy, kit, flags)
  const result = (await registered().run(c.ctx)) as
    | { exitCode?: number; data?: Record<string, unknown> }
    | undefined
  rmSync(root, { recursive: true, force: true })
  cpSync(copy, root, { recursive: true })
  return { ...c, exitCode: result?.exitCode ?? 0, data: result?.data }
}

const configOf = (root: string) => readFileSync(join(root, 'config', 'auth.ts'), 'utf8')
const kitOf = (root: string) => {
  const read = readKitSource(configOf(root))
  if (!read.ok) throw new Error(read.reason)
  return read
}

describe('auth:kit status', () => {
  it("writtenFeatures: the file's switches with engine defaults, without what overrides them", () => {
    expect(writtenFeatures({})).toMatchObject({
      password: true,
      passwordConfirmation: true,
      browserSessions: true,
      twoFactor: false,
      screens: true,
    })
    // A top-level registration is reported separately, never folded in.
    expect(writtenFeatures({ registration: true }).registration).toBe(false)
    expect(writtenFeatures({ features: { screens: false } }).screens).toBe(false)
  })

  it('names the recorded kit and every switch, and changes nothing', async () => {
    const root = await app('basic')
    const before = configOf(root)
    const got = await run(root)
    expect(got.exitCode).toBe(0)
    expect(got.text()).toMatch(/basic/)
    expect(got.text()).toMatch(/twoFactor: off/)
    expect(got.text()).toMatch(/screens: on/)
    expect(got.data).toMatchObject({ kit: 'basic', matching: ['basic'], custom: [] })
    expect(configOf(root)).toBe(before)
  })

  it('reports switches changed away from the kit', async () => {
    const root = await app(
      'basic',
      authConfigSource('basic').replace('twoFactor: false', 'twoFactor: true'),
    )
    const got = await run(root)
    expect(got.data).toMatchObject({ kit: 'basic', custom: ['twoFactor'] })
  })

  it('an app without a marker: the kits its switches match', async () => {
    const root = await app('api', authConfigSource('api').replace(/^ {4}\/\/ Auth kit:.*\n/m, ''))
    const got = await run(root)
    expect(got.data).toMatchObject({ kit: null, matching: ['api'] })
  })
})

describe('auth:kit upgrade', () => {
  it('basic → full: writes the switches, copies the migrations, idempotent after', async () => {
    const root = await app('basic')
    const got = await run(root, 'full')
    expect(got.exitCode, got.text()).toBe(0)
    expect(got.data).toMatchObject({
      kit: 'full',
      changed: true,
      enabled: ['twoFactor', 'passkeys', 'apiTokens', 'browserSessions'],
      disabled: [],
    })
    expect(kitOf(root).kit).toBe('full')
    expect(readdirSync(join(root, 'database', 'migrations')).length).toBeGreaterThan(0)
    expect(got.text()).toMatch(/node strut migrate/)
    // Passkeys need no block: it comes from APP_URL.
    expect(got.text()).toMatch(/APP_URL/)
    expect(kitOf(root).features).toEqual(kitFeatures('full'))
    // Again: nothing changes, nothing copied.
    const before = configOf(root)
    const again = await run(root, 'full')
    expect(again.exitCode).toBe(0)
    expect(again.data).toMatchObject({ changed: false })
    expect(configOf(root)).toBe(before)
  })

  it('--pretend shows the plan and writes nothing', async () => {
    const root = await app('basic')
    const before = configOf(root)
    const got = await run(root, 'full', { pretend: true })
    expect(got.exitCode).toBe(0)
    expect(got.data).toMatchObject({ pretend: true, changed: false })
    expect(configOf(root)).toBe(before)
  })

  it('keeps the answered switches (registration) across a switch', async () => {
    const root = await app('basic', authConfigSource('basic', { registration: true }))
    await run(root, 'full')
    expect(kitOf(root).features['registration']).toBe(true)
  })
})

describe('auth:kit downgrade fails closed', () => {
  it('needs --confirm outside a terminal; the file stays as it was', async () => {
    const root = await app('full')
    const before = configOf(root)
    const got = await run(root, 'basic')
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/--confirm/)
    expect(configOf(root)).toBe(before)
  })

  it('full → basic with --confirm: switches off, two-factor secrets and passkeys stay stored', async () => {
    const root = await app('full')
    await adaWithSecondFactor(root)
    const got = await run(root, 'basic', { confirm: true })
    expect(got.exitCode, got.text()).toBe(0)
    expect(got.data).toMatchObject({
      kit: 'basic',
      disabled: ['twoFactor', 'passkeys', 'apiTokens', 'browserSessions'],
    })
    expect(kitOf(root).kit).toBe('basic')
    // Nothing deleted: the purge statements are printed, never run.
    expect(count(root, 'passkeys')).toBe(1)
    await withStore(root, async (s) => {
      expect((await s.findUserByEmail(ADA))?.twoFactorConfirmedAt).toBe(2)
    })
    expect(got.text()).toMatch(/UPDATE users SET two_factor_secret = NULL/)
    expect(got.text()).toMatch(/DELETE FROM passkeys/)
    // And back up again: the kept credentials work as before.
    expect((await run(root, 'full')).exitCode).toBe(0)
    expect(count(root, 'passkeys')).toBe(1)
  })

  it('revokes API tokens when apiTokens goes off, before the switch is written', async () => {
    const root = await app('full')
    const idp = await openIdentityAdmin({ root })
    try {
      await idp.createToken({ email: ADA, name: 'CI' })
      await idp.createToken({ email: ADA, name: 'Sync' })
    } finally {
      await idp.close()
    }
    expect(count(root, 'personal_access_tokens')).toBe(2)
    const pretend = await run(root, 'basic', { pretend: true })
    expect(pretend.text()).toMatch(/2 live API token/)
    expect(count(root, 'personal_access_tokens')).toBe(2)
    const got = await run(root, 'basic', { confirm: true })
    expect(got.exitCode, got.text()).toBe(0)
    expect(got.data).toMatchObject({ revokedTokens: 2 })
    expect(count(root, 'personal_access_tokens')).toBe(0)
  })

  it("names the database first, and the revocations reach the app's listeners", async () => {
    const root = await app('full')
    const idp = await openIdentityAdmin({ root })
    try {
      await idp.createToken({ email: ADA, name: 'CI' })
      await idp.createToken({ email: ADA, name: 'Sync' })
    } finally {
      await idp.close()
    }
    const events: AuthEvent[] = []
    let closed = 0
    const appPorts = async (): Promise<CommandPorts> => ({
      ports: {
        mailer: { send: async () => undefined },
        events: { emit: (event) => void events.push(event) },
        mails: true,
      },
      close: async () => {
        closed++
      },
    })
    const copy = mkdtempSync(join(tmpdir(), 'sv-auth-kit-run-'))
    dirs.push(copy)
    cpSync(root, copy, { recursive: true })
    const c = cli(copy, 'basic', { confirm: true })
    const got = await createKitCommand(undefined, appPorts).run(c.ctx)
    expect(got?.exitCode ?? 0, c.lines.join('\n')).toBe(0)
    const text = c.lines.join('\n')
    expect(text).toMatch(/Database: sqlite:.*\(APP_ENV=local\)/)
    expect(text.indexOf('Database:')).toBeLessThan(text.indexOf('live API token'))
    expect(events.filter((e) => e.type === 'token.revoked')).toHaveLength(2)
    expect(text).not.toMatch(/did not get the token revocations/)
    expect(closed).toBe(1)
  })

  it('says when the app could not be booted for its listeners', async () => {
    const root = await app('full')
    const idp = await openIdentityAdmin({ root })
    try {
      await idp.createToken({ email: ADA, name: 'CI' })
    } finally {
      await idp.close()
    }
    const copy = mkdtempSync(join(tmpdir(), 'sv-auth-kit-run-'))
    dirs.push(copy)
    cpSync(root, copy, { recursive: true })
    const c = cli(copy, 'basic', { confirm: true })
    const got = await createKitCommand(undefined, async () => ({
      reason: 'the app did not boot (test)',
      close: async () => undefined,
    })).run(c.ctx)
    expect(got?.data).toMatchObject({ revokedTokens: 1 })
    expect(c.lines.join('\n')).toMatch(
      /did not get the token revocations \(the app did not boot \(test\)\)/,
    )
  })

  it('refuses when an account would be left with no way in (passkey only, passkeys off)', async () => {
    const root = await app('full')
    await passkeyOnlyUser(root)
    const before = configOf(root)
    const got = await run(root, 'basic', { confirm: true })
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/1 account/)
    expect(configOf(root)).toBe(before)
    expect(count(root, 'passkeys')).toBe(1)
  })

  it('a switch that touches no stored data (screens) still needs a confirmation', async () => {
    const root = await app('basic')
    const got = await run(root, 'api', { pretend: true })
    expect(got.exitCode).toBe(0)
    const confirmed = await run(root, 'api', { confirm: true })
    expect(confirmed.exitCode, confirmed.text()).toBe(0)
    expect(kitOf(root).kit).toBe('api')
  })

  it('a typed confirmation in a terminal: only the exact kit name goes ahead', async () => {
    const root = await app('full')
    const before = configOf(root)
    const answering = (answer: string) => {
      const written: string[] = []
      const input = Object.assign(new EventEmitter(), {
        isTTY: true,
        isRaw: false,
        setRawMode(this: { isRaw: boolean }, m: boolean) {
          this.isRaw = m
          return this
        },
        resume(this: { emit: (e: string, b: Buffer) => void }) {
          setImmediate(() => this.emit('data', Buffer.from(`${answer}\r`, 'utf8')))
          return this
        },
        pause() {
          return this
        },
      })
      return { input, output: { write: (t: string) => void written.push(t) } }
    }
    const wrong = cli(root, 'basic', {}, { interactive: true })
    const no = await createKitCommand(() => answering('full') as never).run(wrong.ctx)
    expect(no).toMatchObject({ exitCode: 3 })
    expect(configOf(root)).toBe(before)
    const right = cli(root, 'basic', {}, { interactive: true })
    const yes = await createKitCommand(() => answering('basic') as never).run(right.ctx)
    expect(yes?.exitCode ?? 0, right.lines.join('\n')).toBe(0)
    expect(kitOf(root).kit).toBe('basic')
  })
})

describe('auth:kit after a downgrade (security review)', () => {
  it('a run on the kit already written sweeps API tokens made since, and only then', async () => {
    const root = await app('full')
    expect((await run(root, 'basic', { confirm: true })).exitCode).toBe(0)
    // Nothing to sweep: plain "already".
    expect((await run(root, 'basic')).data).toMatchObject({ changed: false, revokedTokens: 0 })
    // A token made while the app still ran the old kit (or by a script) is found and revoked.
    await withStore(root, async (s) => {
      const ada = await s.findUserByEmail(ADA)
      if (ada === undefined) throw new Error('no Ada')
      await s.addToken({
        id: '00000000-0000-4000-8000-0000000000c1',
        userId: ada.id,
        name: 'late',
        digest: 'late-digest',
        abilities: ['*'],
        createdAt: 1,
        lastUsedAt: null,
        expiresAt: null,
      })
    })
    const unconfirmed = await run(root, 'basic')
    expect(unconfirmed.exitCode).toBe(3)
    expect(count(root, 'personal_access_tokens')).toBe(1)
    const swept = await run(root, 'basic', { confirm: true })
    expect(swept.exitCode, swept.text()).toBe(0)
    expect(swept.data).toMatchObject({ changed: false, revokedTokens: 1 })
    expect(count(root, 'personal_access_tokens')).toBe(0)
  })

  it('refuses to count an app with no database (counts would all be zero)', async () => {
    const root = await app('full')
    rmSync(join(root, 'config', 'database.ts'))
    const before = configOf(root)
    const got = await run(root, 'basic', { confirm: true })
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/in memory/)
    expect(configOf(root)).toBe(before)
  })

  it('refuses a file whose features do not load as they read (a second features key)', async () => {
    const source = `${authConfigSource('full').replace(/\n}\n$/, '')}\n  features: { apiTokens: false },\n}\n`
    const root = await app('full', source, false)
    const got = await run(root, 'basic', { confirm: true })
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/does not load as/)
    expect(configOf(root)).toBe(source)
  })

  it('never overwrites an edit made while the prompt waited', async () => {
    const root = await app('full')
    const file = join(root, 'config', 'auth.ts')
    const input = Object.assign(new EventEmitter(), {
      isTTY: true,
      isRaw: false,
      setRawMode(this: { isRaw: boolean }, m: boolean) {
        this.isRaw = m
        return this
      },
      resume(this: { emit: (e: string, b: Buffer) => void }) {
        setImmediate(() => {
          writeFileSync(file, `${readFileSync(file, 'utf8')}// edited meanwhile\n`)
          this.emit('data', Buffer.from('basic\r', 'utf8'))
        })
        return this
      },
      pause() {
        return this
      },
    })
    const c = cli(root, 'basic', {}, { interactive: true })
    const got = await createKitCommand(
      () => ({ input, output: { write: () => true } }) as never,
    ).run(c.ctx)
    expect(got).toMatchObject({ exitCode: 3 })
    expect(c.lines.join('\n')).toMatch(/changed while this command was waiting/)
    expect(configOf(root)).toMatch(/edited meanwhile/)
    expect(kitOf(root).kit).toBe('full')
  })
})

describe('auth:kit refusals', () => {
  it('an unknown kit: exit 2, naming the kits', async () => {
    const root = await app('basic')
    for (const bad of ['none', 'jetstream', 'Full']) {
      const got = await run(root, bad)
      expect(got.exitCode).toBe(2)
      expect(got.text()).toMatch(/api, headless, basic, full/)
    }
  })

  it('no config/auth.ts: exit 3, pointing at install:auth', async () => {
    const root = await app('basic')
    rmSync(join(root, 'config', 'auth.ts'))
    const got = await run(root, 'full')
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/install:auth/)
  })

  it('the deprecated Better Auth adapter: refused', async () => {
    const root = await app(
      'basic',
      authConfigSource('basic').replace(
        'export default {',
        "export default {\n  identity: 'better-auth',",
      ),
      false,
    )
    const got = await run(root, 'full')
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/Better Auth/)
  })

  it('a features object it cannot edit safely: the block to paste, file untouched', async () => {
    const source =
      'const base = { twoFactor: true }\nexport default { features: { ...base, password: true } }\n'
    const root = await app('basic', source)
    const got = await run(root, 'full')
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/twoFactor: true,/)
    expect(configOf(root)).toBe(source)
  })

  it('a top-level registration: true the kit would turn off: refused', async () => {
    const root = await app(
      'full',
      authConfigSource('full').replace(
        'export default {',
        'export default {\n  registration: true,',
      ),
    )
    const got = await run(root, 'api', { confirm: true })
    expect(got.exitCode).toBe(3)
    expect(got.text()).toMatch(/registration/)
  })
})

describe('install:auth --kit', () => {
  it('writes the chosen kit, refuses an unknown one', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-kit-install-'))
    dirs.push(root)
    writeSkeletonConfig(root, { connection: 'sqlite' })
    const install = commands.find((c) => c.name === 'install:auth')
    if (!install) throw new Error('no install:auth')
    const bad = cli(root, undefined, { kit: 'none' })
    expect(await install.run(bad.ctx)).toMatchObject({ exitCode: 2 })
    const good = cli(root, undefined, { kit: 'api' })
    await install.run(good.ctx)
    // (This bare folder has no bootstrap/providers.ts, so install:auth asks for that step by
    // hand; the config is written first either way.)
    expect(good.lines.join('\n')).toMatch(/Created config\/auth\.ts with the api kit/)
    expect(kitOf(root)).toMatchObject({ kit: 'api' })
    expect(kitOf(root).features).toEqual(kitFeatures('api'))
  })
})
