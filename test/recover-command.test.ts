/**
 * `node strut auth:recover` (RFC-0030 §5): get back into an app from the server's terminal.
 *
 * Every test runs on a new app's real config files (the skeleton's `defineConfig` files, SQLite),
 * through the same path as the other `auth:*` commands. What is checked: a password reset (and
 * that it signs everything out), a new admin, a reset of two-factor and passkeys, a sign-out
 * everywhere, the audit record, the refusals without a terminal, who counts as an admin (the
 * global role, and a team's owners with `--team`), and that no secret reaches the output or the
 * audit log.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import type { AuthPrompter } from '../src/command-support.ts'
import commands, { type AuthCommandContext } from '../src/commands.ts'
import type { AuthEvent } from '../src/engine/ports/events.ts'
import type { AuthMail } from '../src/engine/ports/mailer.ts'
import { sqliteAuthStore } from '../src/engine/store/sqlite.ts'
import type { PromptTerminal } from '../src/hidden-prompt.ts'
import type { CommandPorts } from '../src/identity/app-ports.ts'
import { printable } from '../src/printable.ts'
import type { RecoveryAuditRecord } from '../src/recover-audit.ts'
import { createRecoverCommand } from '../src/recover-command.ts'
import { browserRequest } from '../src/testing/helpers.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'the original long password' // trufflehog:ignore
const NEW_PASSWORD = 'a recovered long password 4' // trufflehog:ignore
const ADMIN = 'admin@acme.test'
const OTHER = 'other@acme.test'
const OWNER = 'owner@acme.test'
const APP = 'http://localhost:3000'
const TOTP_SECRET = 'sealed-totp-secret-placeholder' // trufflehog:ignore

const OWNED = /^(?:DB_|APP_|SV_RC_|LOG_)/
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

/** A terminal that answers each hidden prompt with the next scripted keystrokes. */
class FakeTty extends EventEmitter {
  readonly isTTY: boolean
  isRaw = false
  readonly written: string[] = []
  readonly output = { write: (text: string) => void this.written.push(text) }
  private readonly answers: string[]
  constructor(answers: string[] = [], tty = true) {
    super()
    this.answers = answers
    this.isTTY = tty
  }
  setRawMode(mode: boolean): this {
    this.isRaw = mode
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

/** A prompter that answers visible questions from a script, and records what it was asked. */
function prompter(answers: { confirm?: boolean[]; text?: string[]; select?: string[] }) {
  const asked: string[] = []
  const p: AuthPrompter = {
    interactive: true,
    async confirm(message) {
      asked.push(message)
      return answers.confirm?.shift() ?? false
    },
    async text(message) {
      asked.push(message)
      return answers.text?.shift() ?? ''
    },
    async select(message) {
      asked.push(message)
      return answers.select?.shift() ?? ''
    },
  }
  return { p, asked }
}

interface AppOptions {
  readonly teams?: boolean
}

/** A new SQLite app (skeleton config files), migrated, with an admin and another account. */
async function app(options: AppOptions = {}): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-recover-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(
    join(root, 'config', 'auth.ts'),
    `export default {
  features: { password: true, twoFactor: true, passkeys: true, apiTokens: true, teams: ${options.teams ?? false} },
  passkeys: { rpId: 'localhost', rpName: 'Acme', origins: ['${APP}'] },
  roles: {
    admin: { scope: 'global', permissions: ['*'] },
    editor: { scope: 'global', permissions: ['*.viewAny'] },
    owner: { scope: 'tenant', permissions: ['*'] },
    member: { scope: 'tenant', permissions: ['*.viewAny'] },
  },
}
`,
  )
  if (options.teams)
    writeFileSync(
      join(root, 'config', 'tenancy.ts'),
      `export default { enabled: true, column: 'tenant_id' }\n`,
    )
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=${APP}\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  const idp = await openIdentityAdmin({ root })
  try {
    await idp.createUser({
      email: ADMIN,
      name: 'Ada',
      password: PASSWORD,
      roles: ['admin'],
      verified: true,
    })
    await idp.createUser({
      email: OTHER,
      name: 'Otto',
      password: PASSWORD,
      roles: ['editor'],
      verified: true,
    })
  } finally {
    await idp.close()
  }
  return root
}

/** The app's identity store, opened on its SQLite file for the duration of `fn`. */
async function withStore<T>(
  root: string,
  fn: (store: ReturnType<typeof sqliteAuthStore>) => Promise<T>,
): Promise<T> {
  const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
  try {
    return await fn(sqliteAuthStore(db))
  } finally {
    db.close()
  }
}

/** Straight in the app's database: a session, a token, a passkey, a TOTP and recovery codes. */
function seedCredentials(root: string, email: string) {
  return withStore(root, async (store) => {
    const user = await store.findUserByEmail(email)
    if (!user) throw new Error(email)
    const now = Date.now()
    const ids = {
      userId: user.id,
      session: randomBytes(32).toString('hex'),
      token: randomBytes(32).toString('hex'),
      credentialId: randomBytes(16).toString('base64url'),
    }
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
      name: 'CI token',
      digest: ids.token,
      abilities: ['*'],
      createdAt: now,
      lastUsedAt: null,
      expiresAt: now + 86_400_000,
    })
    await store.addPasskey({
      id: randomUUID(),
      userId: user.id,
      name: 'Laptop key',
      credentialId: ids.credentialId,
      publicKey: 'AA',
      counter: 0,
      transports: [],
      backedUp: false,
      createdAt: now,
      lastUsedAt: null,
    })
    await store.updateUser(user.id, {
      twoFactorSecret: TOTP_SECRET,
      twoFactorConfirmedAt: now,
      twoFactorLastStep: null,
    })
    await store.replaceRecoveryCodes(user.id, ['a'.repeat(64), 'b'.repeat(64)])
    return ids
  })
}

type Seeded = Awaited<ReturnType<typeof seedCredentials>>

/** What is left of an account's credentials. */
function credentials(root: string, ids: Seeded) {
  return withStore(root, async (store) => {
    const user = await store.findUserById(ids.userId)
    return {
      session: (await store.findSession(ids.session)) !== undefined,
      token: (await store.findTokenByDigest(ids.token)) !== undefined,
      passkey: (await store.findPasskeyByCredentialId(ids.credentialId)) !== undefined,
      totp: user?.twoFactorConfirmedAt !== null,
      recoveryCodes: await store.countRecoveryCodes(ids.userId),
    }
  })
}

async function signsIn(root: string, email: string, password: string): Promise<boolean> {
  const idp = await openIdentityAdmin({ root })
  try {
    const result = await idp.engine.signIn(
      { email, password },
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

interface RunSetup {
  readonly tty?: FakeTty
  readonly prompt?: AuthPrompter
  readonly stdin?: string
  readonly auditFails?: boolean
  readonly realAudit?: boolean
  /** Pretend the process runs as root. */
  readonly root?: boolean
  /** The app's ports (default: none, "no mailer is bound"). */
  readonly appPorts?: (root: string) => Promise<CommandPorts>
}

/** A booted app's ports, recording every mail, event and boot. */
function fakeApp(mails = true) {
  const sent: AuthMail[] = []
  const events: AuthEvent[] = []
  const boots: string[] = []
  let closed = 0
  const appPorts = async (root: string): Promise<CommandPorts> => {
    boots.push(root)
    return {
      ports: {
        mailer: { send: async (mail) => void sent.push(mail) },
        events: { emit: (event) => void events.push(event) },
        mails,
      },
      ...(mails ? {} : { reason: 'no mailer is bound (AuthMailerToken)' }),
      close: async () => {
        closed++
      },
    }
  }
  return { sent, events, boots, appPorts, closed: () => closed }
}

/** Run `auth:recover` with a fake terminal, an optional prompter and a recording audit writer. */
async function recover(root: string, flags: AuthCommandContext['flags'], setup: RunSetup = {}) {
  const lines: string[] = []
  const records: RecoveryAuditRecord[] = []
  const tty = setup.tty ?? new FakeTty([], false)
  const command = createRecoverCommand({
    terminal: () => tty.terminal(),
    readStdin: async () => setup.stdin ?? '',
    isRoot: () => setup.root === true,
    appPorts:
      setup.appPorts ??
      (async () => ({
        reason: 'no mailer is bound (AuthMailerToken)',
        close: async () => undefined,
      })),
    ...(setup.realAudit
      ? {}
      : {
          audit: () => async (record: RecoveryAuditRecord) => {
            if (setup.auditFails) throw new Error('disk full')
            records.push(record)
          },
        }),
  })
  const ctx: AuthCommandContext = {
    flags,
    requireProject: () => ({ root }),
    ...(setup.prompt ? { prompt: setup.prompt } : {}),
    out: {
      line: (t = '') => void lines.push(t),
      success: (t) => void lines.push(t),
      info: (t) => void lines.push(t),
      warn: (t) => void lines.push(t),
    },
  }
  const result = (await command.run(ctx)) as { exitCode?: number; data?: unknown } | undefined
  return { result, exitCode: result?.exitCode, text: lines.join('\n'), records, tty }
}

describe('auth:recover', () => {
  test('is contributed with the other auth commands, and never takes a password flag', () => {
    const found = commands.find((c) => c.name === 'auth:recover')
    expect(found).toBeDefined()
    const flags = Object.keys(found?.flags ?? {})
    expect(flags).not.toContain('password')
    expect(flags).toEqual(expect.arrayContaining(['password-env', 'password-stdin', 'yes']))
  })

  test('as root it refuses before opening anything, unless --allow-root (then it warns)', async () => {
    const root = await app()
    const ids = await seedCredentials(root, ADMIN)
    const refused = await recover(
      root,
      { email: ADMIN, 'sign-out': true, yes: true },
      { root: true },
    )
    expect(refused.exitCode).toBe(3)
    expect(refused.text).toContain('running as root')
    expect(refused.text).not.toContain('APP_ENV')
    expect((await credentials(root, ids)).session).toBe(true)
    const allowed = await recover(
      root,
      { email: ADMIN, 'sign-out': true, yes: true, 'allow-root': true },
      { root: true },
    )
    expect(allowed.exitCode).toBeUndefined()
    expect(allowed.text).toContain('--allow-root')
    expect((await credentials(root, ids)).session).toBe(false)
  })

  test('--list shows the platform admins (global role admin) and nobody else', async () => {
    const root = await app()
    const run = await recover(root, { list: true })
    expect(run.exitCode).toBeUndefined()
    expect(run.text).toContain('APP_ENV=local')
    expect(run.text).toContain('Platform admins')
    expect(run.text).toContain(ADMIN)
    expect(run.text).not.toContain(OTHER)
    expect(run.records).toEqual([])
  })

  test('resets a password from an env var NAME: signs everything out, keeps factors, audits', async () => {
    const root = await app()
    const ids = await seedCredentials(root, ADMIN)
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const run = await recover(root, { email: ADMIN, 'password-env': 'SV_RC_PW', yes: true })
    expect(run.exitCode).toBeUndefined()
    // The variable is gone from the process once read.
    expect(process.env['SV_RC_PW']).toBeUndefined()
    expect(await credentials(root, ids)).toEqual({
      session: false,
      token: false,
      passkey: true,
      totp: true,
      recoveryCodes: 2,
    })
    expect(await signsIn(root, ADMIN, PASSWORD)).toBe(false)
    expect(run.records).toEqual([
      {
        actions: ['reset-password'],
        userId: ids.userId,
        changes: expect.objectContaining({ password: true, sessions: 1, tokens: 1 }),
      },
    ])
    expect(run.text).not.toContain(NEW_PASSWORD)
    expect(JSON.stringify(run.records)).not.toContain(NEW_PASSWORD)
    expect(JSON.stringify(run.records)).not.toContain(ADMIN)
  })

  test('resets a password from a hidden prompt (asked twice), after a confirmation', async () => {
    const root = await app()
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\r`])
    const { p, asked } = prompter({ confirm: [true] })
    const run = await recover(root, { email: ADMIN, 'reset-password': true }, { tty, prompt: p })
    expect(run.exitCode).toBeUndefined()
    expect(asked).toEqual(['Go ahead?'])
    expect(await signsIn(root, ADMIN, NEW_PASSWORD)).toBe(true)
    expect(run.text + tty.written.join('')).not.toContain(NEW_PASSWORD)
  })

  test('declining the confirmation changes nothing', async () => {
    const root = await app()
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\r`])
    const { p } = prompter({ confirm: [false] })
    const run = await recover(root, { email: ADMIN, 'reset-password': true }, { tty, prompt: p })
    expect(run.exitCode).toBe(3)
    expect(run.text).toContain('Cancelled. Nothing was changed.')
    expect(await signsIn(root, ADMIN, PASSWORD)).toBe(true)
    expect(run.records).toEqual([])
  })

  test('--password-stdin reads the first line of piped input', async () => {
    const root = await app()
    const run = await recover(
      root,
      { email: OTHER, 'password-stdin': true, yes: true },
      { stdin: `${NEW_PASSWORD}\nignored second line\n` },
    )
    expect(run.exitCode).toBeUndefined()
    expect(await signsIn(root, OTHER, NEW_PASSWORD)).toBe(true)
  })

  test('--reset-2fa removes TOTP, recovery codes and passkeys, and signs everything out', async () => {
    const root = await app()
    const ids = await seedCredentials(root, ADMIN)
    const run = await recover(root, { email: ADMIN, 'reset-2fa': true, yes: true })
    expect(run.exitCode).toBeUndefined()
    expect(await credentials(root, ids)).toEqual({
      session: false,
      token: false,
      passkey: false,
      totp: false,
      recoveryCodes: 0,
    })
    // The password still works, and asks no second factor.
    expect(await signsIn(root, ADMIN, PASSWORD)).toBe(true)
    expect(run.records[0]).toMatchObject({
      actions: ['reset-2fa'],
      changes: { twoFactor: true, passkeys: 1, recoveryCodes: 2, sessions: 1, tokens: 1 },
    })
    expect(JSON.stringify(run.records)).not.toContain(TOTP_SECRET)
    expect(run.text).not.toContain(TOTP_SECRET)
  })

  test('--sign-out ends every session and token and keeps every factor', async () => {
    const root = await app()
    const ids = await seedCredentials(root, ADMIN)
    const run = await recover(root, { email: ADMIN, 'sign-out': true, yes: true })
    expect(run.exitCode).toBeUndefined()
    expect(await credentials(root, ids)).toEqual({
      session: false,
      token: false,
      passkey: true,
      totp: true,
      recoveryCodes: 2,
    })
    expect(run.records[0]).toMatchObject({ actions: ['sign-out'], changes: { sessions: 1 } })
  })

  test('refuses a 2FA reset that would leave no way in, before anything changes', async () => {
    const root = await app()
    const ids = await seedCredentials(root, OTHER)
    // A passkey-only account: no password, email links off.
    await withStore(root, (store) => store.updateUser(ids.userId, { passwordHash: null }))
    const run = await recover(root, { email: OTHER, 'reset-2fa': true, yes: true })
    expect(run.exitCode).toBe(3)
    expect(run.text).toContain('no way to sign in')
    expect((await credentials(root, ids)).passkey).toBe(true)
    expect(run.records).toEqual([])
    // With a new password in the same run it goes through.
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const fixed = await recover(root, {
      email: OTHER,
      'reset-2fa': true,
      'password-env': 'SV_RC_PW',
      yes: true,
    })
    expect(fixed.exitCode).toBeUndefined()
    expect((await credentials(root, ids)).passkey).toBe(false)
    expect(await signsIn(root, OTHER, NEW_PASSWORD)).toBe(true)
    expect(fixed.records[0]?.actions).toEqual(['reset-password', 'reset-2fa'])
  })

  test('--create-admin makes a confirmed admin with the global role, and audits it', async () => {
    const root = await app()
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const run = await recover(root, {
      'create-admin': true,
      email: 'ops@acme.test',
      'password-env': 'SV_RC_PW',
      yes: true,
    })
    expect(run.exitCode).toBeUndefined()
    expect(await signsIn(root, 'ops@acme.test', NEW_PASSWORD)).toBe(true)
    expect((await recover(root, { list: true })).text).toContain('ops@acme.test')
    expect(run.records[0]).toMatchObject({ actions: ['create-admin'] })
    expect(run.text).not.toContain(NEW_PASSWORD)
  })

  test('--create-admin never takes over an existing account', async () => {
    const root = await app()
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const run = await recover(root, {
      'create-admin': true,
      email: OTHER,
      'password-env': 'SV_RC_PW',
      yes: true,
    })
    expect(run.exitCode).toBe(4)
    expect(await signsIn(root, OTHER, PASSWORD)).toBe(true)
    expect((await recover(root, { list: true })).text).not.toContain(OTHER)
  })

  test('in a terminal, --create-admin asks for the email again; a mismatch changes nothing', async () => {
    const root = await app()
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\r`])
    const { p } = prompter({ text: ['opps@acme.test'], confirm: [true] })
    const run = await recover(
      root,
      { 'create-admin': true, email: 'ops@acme.test' },
      { tty, prompt: p },
    )
    expect(run.exitCode).toBe(3)
    expect(run.text).toContain('do not match')
    expect((await recover(root, { list: true })).text).not.toContain('ops@acme.test')
  })

  test('the guided flow lists the admins, then resets the chosen account', async () => {
    const root = await app()
    const tty = new FakeTty([`${NEW_PASSWORD}\r`, `${NEW_PASSWORD}\r`])
    const { p, asked } = prompter({ select: ['reset-password'], text: [ADMIN], confirm: [true] })
    const run = await recover(root, {}, { tty, prompt: p })
    expect(run.exitCode).toBeUndefined()
    expect(run.text).toContain(ADMIN)
    expect(asked).toEqual(['What do you want to do?', 'Email of the account: ', 'Go ahead?'])
    expect(await signsIn(root, ADMIN, NEW_PASSWORD)).toBe(true)
  })

  describe('without a terminal', () => {
    test('no flags: refuses with the flags it needs (exit 2), nothing opened', async () => {
      const run = await recover('/nonexistent-project', {})
      expect(run.exitCode).toBe(2)
      expect(run.text).toContain('--list')
      expect(run.text).toContain('--password-env')
    })

    test('--reset-password with no terminal to ask in: exit 2, nothing changed', async () => {
      const root = await app()
      const run = await recover(root, { email: ADMIN, 'reset-password': true, yes: true })
      expect(run.exitCode).toBe(2)
      expect(await signsIn(root, ADMIN, PASSWORD)).toBe(true)
    })

    test('a change without --yes: exit 2 after showing the plan, nothing changed', async () => {
      const root = await app()
      const ids = await seedCredentials(root, ADMIN)
      const run = await recover(root, { email: ADMIN, 'sign-out': true })
      expect(run.exitCode).toBe(2)
      expect(run.text).toContain('About to change')
      expect(run.text).toContain('--yes')
      expect((await credentials(root, ids)).session).toBe(true)
    })

    test('--password-stdin from a terminal is refused (it reads piped input only)', async () => {
      const root = await app()
      const run = await recover(
        root,
        { email: ADMIN, 'password-stdin': true, yes: true },
        { tty: new FakeTty([], true) },
      )
      expect(run.exitCode).toBe(2)
    })
  })

  test('usage errors exit 2 before anything is opened', async () => {
    const cases: AuthCommandContext['flags'][] = [
      { list: true, 'sign-out': true },
      { list: true, email: ADMIN },
      { email: ADMIN },
      { 'create-admin': true },
      { 'create-admin': true, email: 'x@acme.test', 'reset-2fa': true },
    ]
    for (const flags of cases)
      expect((await recover('/nonexistent-project', flags)).exitCode).toBe(2)
  })

  test('an unknown account is refused (exit 3) and nothing is audited', async () => {
    const root = await app()
    const run = await recover(root, { email: 'nobody@acme.test', 'sign-out': true, yes: true })
    expect(run.exitCode).toBe(3)
    expect(run.records).toEqual([])
  })

  test('a failed audit write is reported after the change (exit 1), never hidden', async () => {
    const root = await app()
    const run = await recover(
      root,
      { email: ADMIN, 'sign-out': true, yes: true },
      { auditFails: true },
    )
    expect(run.exitCode).toBe(1)
    expect(run.text).toContain('disk full')
  })

  test('a failure after the first change says what was done and audits it as partial (exit 1)', async () => {
    const root = await app()
    const ids = await seedCredentials(root, ADMIN)
    // The second step (removing recovery codes) fails in the database; the first (the password)
    // has already happened by then.
    const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
    db.exec(
      "CREATE TRIGGER fail_codes BEFORE DELETE ON two_factor_recovery_codes BEGIN SELECT RAISE(ABORT, 'disk gone'); END",
    )
    db.close()
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const run = await recover(root, {
      email: ADMIN,
      'password-env': 'SV_RC_PW',
      'reset-2fa': true,
      yes: true,
    })
    expect(run.exitCode).toBe(1)
    expect(run.text).toContain('stopped part way')
    expect(run.text).toContain('reset-password')
    expect(run.text).not.toContain('Nothing was changed')
    expect(await signsIn(root, ADMIN, NEW_PASSWORD)).toBe(true)
    expect((await credentials(root, ids)).recoveryCodes).toBe(2)
    expect(run.records).toEqual([
      expect.objectContaining({
        actions: ['reset-password'],
        partial: true,
        error: 'unexpected_error',
      }),
    ])
  })

  test('says plainly that the owner was not mailed, and why', async () => {
    const root = await app()
    const run = await recover(root, { email: ADMIN, 'sign-out': true, yes: true })
    expect(run.text).toContain('was not mailed (no mailer is bound (AuthMailerToken))')
  })

  test("with the app's mailer and event bus: the owner is mailed, the events are published", async () => {
    const root = await app()
    await seedCredentials(root, ADMIN)
    const booted = fakeApp()
    const run = await recover(
      root,
      { email: ADMIN, 'reset-2fa': true, yes: true },
      { appPorts: booted.appPorts },
    )
    expect(run.exitCode, run.text).toBeUndefined()
    expect(run.text).not.toContain('was not mailed')
    expect(booted.sent.map((m) => [m.kind, m.to])).toEqual([['credentials-removed', ADMIN]])
    expect(booted.events.map((e) => e.type)).toEqual(
      expect.arrayContaining([
        'session.revoked',
        'token.revoked',
        'passkey.removed',
        'two-factor.disabled',
      ]),
    )
    // Mail is sent before the app is shut down, and the app is shut down once.
    expect(booted.closed()).toBe(1)
  })

  test('an app without a mailer: events still published, the owner told nothing', async () => {
    const root = await app()
    await seedCredentials(root, ADMIN)
    const booted = fakeApp(false)
    const run = await recover(
      root,
      { email: ADMIN, 'sign-out': true, yes: true },
      { appPorts: booted.appPorts },
    )
    expect(run.exitCode, run.text).toBeUndefined()
    expect(booted.sent).toEqual([])
    expect(booted.events.map((e) => e.type)).toContain('session.revoked')
    expect(run.text).toContain('was not mailed (no mailer is bound (AuthMailerToken))')
  })

  test('--list does not boot the app', async () => {
    const root = await app()
    const booted = fakeApp()
    await recover(root, { list: true }, { appPorts: booted.appPorts })
    expect(booted.boots).toEqual([])
  })

  test('the real audit record lands in storage/logs/auth_audit.log, with no email or secret', async () => {
    const root = await app()
    process.env['SV_RC_PW'] = NEW_PASSWORD
    const run = await recover(
      root,
      { email: ADMIN, 'password-env': 'SV_RC_PW', yes: true },
      { realAudit: true },
    )
    expect(run.exitCode).toBeUndefined()
    const file = join(root, 'storage', 'logs', 'auth_audit.log')
    expect(existsSync(file)).toBe(true)
    const log = readFileSync(file, 'utf8')
    expect(log).toContain('auth.recover')
    expect(log).toContain('reset-password')
    expect(log).not.toContain(NEW_PASSWORD)
    expect(log).not.toContain(ADMIN)
    expect(log).not.toContain(APP_KEY)
  })

  test('stored values are printed safely: a crafted name cannot rewrite the terminal', async () => {
    const root = await app()
    const crafted = 'Mal\u001b[2J\u202Elory'
    const idp = await openIdentityAdmin({ root })
    try {
      await idp.createUser({
        email: 'mallory@acme.test',
        name: crafted,
        password: PASSWORD,
        roles: ['admin'],
        verified: true,
      })
    } finally {
      await idp.close()
    }
    const run = await recover(root, { list: true })
    expect(run.text).not.toContain('\u001b')
    expect(run.text).not.toContain('\u202E')
    expect(run.text).toContain(printable(crafted))
    // The --json data too: JSON escapes C0 controls only, not bidi or C1 characters.
    const json = JSON.stringify(run.result?.data)
    expect(json).not.toContain('\u202E')
    expect(json).not.toContain('\\u001b')
    expect(json).toContain(printable(crafted))
  })

  describe('teams', () => {
    test('--list --team shows the team owners (team role owner), not the platform admins', async () => {
      const root = await app({ teams: true })
      const idp = await openIdentityAdmin({ root })
      try {
        await idp.createUser({ email: OWNER, name: 'Olivia', password: PASSWORD, verified: true })
      } finally {
        await idp.close()
      }
      const created = await commands
        .find((c) => c.name === 'tenant:create')
        ?.run({
          flags: { name: 'Acme', slug: 'acme', owner: OWNER },
          requireProject: () => ({ root }),
          out: { line() {}, success() {}, info() {}, warn() {} },
        })
      expect((created as { exitCode?: number } | undefined)?.exitCode).toBeUndefined()
      const run = await recover(root, { list: true, team: 'acme' })
      expect(run.exitCode).toBeUndefined()
      expect(run.text).toContain('Owners of team acme')
      expect(run.text).toContain(OWNER)
      expect(run.text).not.toContain(ADMIN)
      // A team owner is not a platform admin.
      expect((await recover(root, { list: true })).text).not.toContain(OWNER)
      expect((await recover(root, { list: true, team: 'nope' })).exitCode).toBe(3)
    })

    test('--team in an app with teams off is refused and says how to turn them on', async () => {
      const root = await app()
      const run = await recover(root, { list: true, team: 'acme' })
      expect(run.exitCode).toBe(3)
      expect(run.text).toContain('teams are off')
    })
  })
})
