/**
 * `node strut auth:user:password`: set an existing account's password from the command line.
 *
 * Found in the 2026-12-01 demo: a new app's first admin gets a one-time password that is never
 * shown, and the app tells the developer to run `node strut user:password …`, a command that did
 * not exist, so nobody could sign in. Every test here runs on a new app's real config files (the
 * skeleton's `defineConfig` files, SQLite) through the same path as `auth:user:create`.
 *
 * Password sources, in order: `--password-env <VAR>`; else a hidden prompt, asked twice, when the
 * input is a terminal (a fake one here); else a usage error that says how. Never a flag, never
 * printed.
 */
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import { PASSWORD_COMMAND_MESSAGES } from '../src/command-messages.ts'
import commands, { type AuthCommandContext, createUserPasswordCommand } from '../src/commands.ts'
import type { AuthEvent } from '../src/engine/ports/events.ts'
import type { AuthMail } from '../src/engine/ports/mailer.ts'
import { sqliteAuthStore } from '../src/engine/store/sqlite.ts'
import type { PromptTerminal } from '../src/hidden-prompt.ts'
import type { CommandPorts } from '../src/identity/app-ports.ts'
import { browserRequest } from '../src/testing/helpers.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 5).toString('base64')}` // trufflehog:ignore
const OLD_PASSWORD = 'the original long password' // trufflehog:ignore
const NEW_PASSWORD = 'a new long enough password 9' // trufflehog:ignore
const EMAIL = 'admin@acme.test'
const APP = 'http://localhost:3000'

const OWNED = /^(?:DB_|APP_|SV_PW_)/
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

/** A terminal that answers each prompt with the next scripted keystrokes once it is asked. */
class FakeTty extends EventEmitter {
  readonly isTTY = true
  isRaw = false
  readonly rawModes: boolean[] = []
  readonly written: string[] = []
  readonly output = { write: (text: string) => void this.written.push(text) }
  private readonly answers: string[]
  constructor(answers: string[] = []) {
    super()
    this.answers = answers
  }
  setRawMode(mode: boolean): this {
    this.isRaw = mode
    this.rawModes.push(mode)
    return this
  }
  resume(): this {
    const next = this.answers.shift()
    if (next !== undefined) setImmediate(() => this.emit('data', Buffer.from(next, 'utf8')))
    return this
  }
  pause(): this {
    return this
  }
  terminal(): PromptTerminal {
    return { input: this, output: this.output }
  }
}

/** A new SQLite app (skeleton config files), migrated, with one account. */
async function app(): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-pw-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(join(root, 'config', 'auth.ts'), 'export default {}\n')
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=${APP}\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  process.env['SV_PW_CREATE'] = OLD_PASSWORD
  const created = await command('auth:user:create').run(
    cli(root, { email: EMAIL, name: 'Admin', 'password-env': 'SV_PW_CREATE' }).ctx,
  )
  expect(created?.exitCode).toBeUndefined()
  return root
}

function cli(
  root: string,
  flags: Record<string, string> = {},
  extra: Pick<AuthCommandContext, 'args' | 'globals'> = {},
) {
  const lines: string[] = []
  const ctx: AuthCommandContext = {
    flags,
    ...extra,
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

function command(name: string) {
  const found = commands.find((c) => c.name === name)
  if (!found) throw new Error(name)
  return found
}

/** Sign in through the app's own engine; true when the password is accepted. */
async function signsIn(root: string, password: string): Promise<boolean> {
  const idp = await openIdentityAdmin({ root })
  try {
    const result = await idp.engine.signIn(
      { email: EMAIL, password },
      browserRequest(APP, {
        method: 'POST',
        ip: `203.0.113.${Math.floor(Math.random() * 200) + 1}`,
      }),
    )
    return result.ok
  } finally {
    await idp.close()
  }
}

/** A remembered session and a personal access token of the account, straight in the app's file. */
async function seedSessionAndToken(root: string): Promise<{ session: string; token: string }> {
  const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
  try {
    const store = sqliteAuthStore(db)
    const user = await store.findUserByEmail(EMAIL)
    if (!user) throw new Error('no user')
    const now = Date.now()
    const ids = { session: 'a'.repeat(64), token: 'b'.repeat(64) }
    await store.createSession({
      digest: ids.session,
      userId: user.id,
      state: 'active',
      createdAt: now,
      lastSeenAt: now,
      expiresAt: now + 86_400_000,
      idleMs: 86_400_000,
      remember: true,
      method: 'password',
      passwordConfirmedAt: null,
      impersonatorId: null,
      ip: null,
      userAgent: null,
    })
    await store.addToken({
      id: randomUUID(),
      userId: user.id,
      name: 'deploy',
      digest: ids.token,
      abilities: ['*'],
      createdAt: now,
      lastUsedAt: null,
      expiresAt: now + 86_400_000,
    })
    return ids
  } finally {
    db.close()
  }
}

async function stillThere(root: string, ids: { session: string; token: string }) {
  const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
  try {
    const store = sqliteAuthStore(db)
    return {
      session: (await store.findSession(ids.session)) !== undefined,
      token: (await store.findTokenByDigest(ids.token)) !== undefined,
    }
  } finally {
    db.close()
  }
}

// Every case migrates a fresh SQLite app and hashes real passwords (scrypt), several times over;
// on a loaded machine one case can pass the shared 30 s limit without anything being wrong.
describe('auth:user:password', { timeout: 90_000 }, () => {
  test('is contributed with an <email> argument, --email, --password-env and --allow-root, and no password flag', () => {
    const c = command('auth:user:password')
    expect(Object.keys(c.args ?? {})).toEqual(['email'])
    expect(Object.keys(c.flags ?? {}).sort()).toEqual(['allow-root', 'email', 'password-env'])
    expect(c.details).toMatch(/never a flag/)
    expect(c.examples).toContain('node strut auth:user:password admin@example.com')
  })

  test('--password-env: sets the password, signs every device out and revokes tokens', async () => {
    const root = await app()
    const ids = await seedSessionAndToken(root)
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    const { ctx, lines } = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    const result = await command('auth:user:password').run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(lines.join('\n')).toMatch(
      /Password set for admin@acme\.test\. Signed out 1 session\(s\) and revoked 1 personal access token\(s\)/,
    )
    expect(result?.data).toMatchObject({ email: EMAIL, sessionsRevoked: 1, tokensRevoked: 1 })
    expect(await stillThere(root, ids)).toEqual({ session: false, token: false })
    expect(await signsIn(root, NEW_PASSWORD)).toBe(true)
    expect(await signsIn(root, OLD_PASSWORD)).toBe(false)
    // Never printed, never returned.
    expect(JSON.stringify({ lines, data: result?.data })).not.toContain(NEW_PASSWORD)
  })

  test("with the app's mailer: the owner is mailed, the events are published, the app shut down", async () => {
    const root = await app()
    await seedSessionAndToken(root)
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    const sent: AuthMail[] = []
    const events: AuthEvent[] = []
    let closed = 0
    const appPorts = async (): Promise<CommandPorts> => ({
      ports: {
        mailer: { send: async (mail) => void sent.push(mail) },
        events: { emit: (event) => void events.push(event) },
        mails: true,
      },
      close: async () => {
        closed++
      },
    })
    const { ctx, lines } = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    const result = await createUserPasswordCommand(undefined, { appPorts }).run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(sent.map((m) => [m.kind, m.to])).toEqual([['password-changed', EMAIL]])
    expect(events.map((e) => e.type)).toEqual(
      expect.arrayContaining(['session.revoked', 'token.revoked', 'password.changed']),
    )
    expect(lines.join('\n')).not.toContain('was not mailed')
    expect(closed).toBe(1)
  })

  test('an app that does not boot: the password is still set, and the command says nobody was mailed', async () => {
    const root = await app()
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    // The real default: this folder has no bootstrap/app.ts, so the app cannot boot.
    const { ctx, lines } = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    const result = await command('auth:user:password').run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(lines.join('\n')).toMatch(/was not mailed \(the app did not boot: /)
    expect(await signsIn(root, NEW_PASSWORD)).toBe(true)
  })

  test('--email works instead of the argument', async () => {
    const root = await app()
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    const result = await command('auth:user:password').run(
      cli(root, { email: EMAIL, 'password-env': 'SV_PW_NEW' }).ctx,
    )
    expect(result?.exitCode).toBeUndefined()
    expect(await signsIn(root, NEW_PASSWORD)).toBe(true)
  })

  test('in a terminal: asked twice, nothing echoed, the terminal restored', async () => {
    const root = await app()
    const ids = await seedSessionAndToken(root)
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\n`])
    const { ctx, lines } = cli(root, {}, { args: { email: EMAIL } })
    const result = await createUserPasswordCommand(() => tty.terminal()).run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    const shown = tty.written.join('')
    expect(shown).toContain('New password for admin@acme.test: ')
    expect(shown).toContain('Repeat the password: ')
    expect(shown).not.toContain(NEW_PASSWORD)
    expect(tty.rawModes).toEqual([true, false, true, false])
    expect(tty.listenerCount('data')).toBe(0)
    expect(await stillThere(root, ids)).toEqual({ session: false, token: false })
    expect(await signsIn(root, NEW_PASSWORD)).toBe(true)
  })

  test('in a terminal: two different entries change nothing (exit 3)', async () => {
    const root = await app()
    const ids = await seedSessionAndToken(root)
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}x\r`])
    const { ctx, lines } = cli(root, {}, { args: { email: EMAIL } })
    const result = await createUserPasswordCommand(() => tty.terminal()).run(ctx)
    expect(result?.exitCode).toBe(3)
    expect(lines.join('\n')).toContain(PASSWORD_COMMAND_MESSAGES.prompt_mismatch)
    expect(await stillThere(root, ids)).toEqual({ session: true, token: true })
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('in a terminal: an empty entry changes nothing (exit 3)', async () => {
    const root = await app()
    const tty = new FakeTty(['\r'])
    const { ctx, lines } = cli(root, {}, { args: { email: EMAIL } })
    expect((await createUserPasswordCommand(() => tty.terminal()).run(ctx))?.exitCode).toBe(3)
    expect(lines.join('\n')).toContain(PASSWORD_COMMAND_MESSAGES.prompt_empty)
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('in a terminal: Ctrl+C cancels with exit 130 and restores the terminal', async () => {
    const root = await app()
    const tty = new FakeTty(['abc\u0003'])
    const { ctx, lines } = cli(root, {}, { args: { email: EMAIL } })
    expect((await createUserPasswordCommand(() => tty.terminal()).run(ctx))?.exitCode).toBe(130)
    expect(lines.join('\n')).toContain(PASSWORD_COMMAND_MESSAGES.prompt_aborted)
    expect(tty.isRaw).toBe(false)
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('a password the sign-up rules refuse changes nothing (exit 3), and says why', async () => {
    const root = await app()
    const ids = await seedSessionAndToken(root)
    process.env['SV_PW_NEW'] = 'short1' // trufflehog:ignore
    const { ctx, lines } = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    expect((await command('auth:user:password').run(ctx))?.exitCode).toBe(3)
    expect(lines.join('\n')).toMatch(/at least 12 characters\. Nothing was changed/)
    expect(lines.join('\n')).not.toContain('short1')
    // Too long is refused the same way (the bound is the engine's, as for sign-up).
    process.env['SV_PW_NEW'] = 'x'.repeat(5000)
    const long = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    expect((await command('auth:user:password').run(long.ctx))?.exitCode).toBe(3)
    expect(long.lines.join('\n')).toMatch(/at most \d+ characters\. Nothing was changed/)
    expect(await stillThere(root, ids)).toEqual({ session: true, token: true })
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('an unknown email: exit 3, nothing asked, nothing changed', async () => {
    const root = await app()
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\r`])
    const { ctx, lines } = cli(root, {}, { args: { email: 'nobody@acme.test' } })
    expect((await createUserPasswordCommand(() => tty.terminal()).run(ctx))?.exitCode).toBe(3)
    expect(lines.join('\n')).toMatch(/No account has the email nobody@acme\.test/)
    expect(tty.written).toEqual([]) // never prompted
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    const viaEnv = cli(
      root,
      { 'password-env': 'SV_PW_NEW' },
      { args: { email: 'nobody@acme.test' } },
    )
    expect((await command('auth:user:password').run(viaEnv.ctx))?.exitCode).toBe(3)
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('usage errors (exit 2): no email, an empty variable, no terminal, --no-interactive', async () => {
    const root = await app()
    const run = (
      flags: Record<string, string>,
      extra: Pick<AuthCommandContext, 'args' | 'globals'>,
      tty?: { isTTY: boolean },
    ) => {
      const c = cli(root, flags, extra)
      const terminal = (): PromptTerminal => {
        const fake = new FakeTty()
        if (tty) Object.defineProperty(fake, 'isTTY', { value: tty.isTTY })
        return fake.terminal()
      }
      return createUserPasswordCommand(terminal)
        .run(c.ctx)
        .then((r) => ({ exitCode: r?.exitCode, text: c.lines.join('\n') }))
    }
    expect(await run({}, {})).toMatchObject({ exitCode: 2, text: PASSWORD_COMMAND_MESSAGES.usage })
    expect(await run({ 'password-env': 'SV_PW_UNSET' }, { args: { email: EMAIL } })).toMatchObject({
      exitCode: 2,
      text: expect.stringContaining('SV_PW_UNSET is empty or not set'),
    })
    expect(await run({}, { args: { email: EMAIL } }, { isTTY: false })).toMatchObject({
      exitCode: 2,
      text: expect.stringContaining('--password-env <VAR>'),
    })
    expect(
      await run({}, { args: { email: EMAIL }, globals: { interactive: false } }),
    ).toMatchObject({ exitCode: 2, text: PASSWORD_COMMAND_MESSAGES.source_missing })
    expect(await signsIn(root, OLD_PASSWORD)).toBe(true)
  })

  test('an app that keeps accounts in memory is refused (exit 3): the change would be lost', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-pw-mem-'))
    dirs.push(root)
    writeFileSync(join(root, '.env'), `APP_KEY=${APP_KEY}\n`)
    mkdirSync(join(root, 'config'))
    writeFileSync(join(root, 'config', 'auth.ts'), 'export default {}\n')
    process.env['SV_PW_NEW'] = NEW_PASSWORD
    const { ctx, lines } = cli(root, { 'password-env': 'SV_PW_NEW' }, { args: { email: EMAIL } })
    expect((await command('auth:user:password').run(ctx))?.exitCode).toBe(3)
    expect(lines.join('\n')).toMatch(/keeps accounts in memory/)
  })
})
