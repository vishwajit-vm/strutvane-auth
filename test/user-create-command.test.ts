/**
 * `node strut auth:user:create`: an account made from the command line that can actually sign in.
 *
 * Found in the 0.3 acceptance run (2026-12-05, G-12 and F-26): with email verification on (the
 * Recommended setup) the command made an account with no role and an unconfirmed address, so it
 * could not sign in, and nothing on the command line could fix that; `--name` was required although
 * it can default; the usage line still said `sv`. Every test runs on a new app's real config files
 * (the skeleton's `defineConfig` files, SQLite), through the same path the CLI takes.
 *
 * Also decision #142: common passwords are refused by default, and `passwords.rejectCommon: false`
 * in config/auth.ts turns the check off.
 */
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import commands, {
  type AuthCommandContext,
  createUserCreateCommand,
  defaultNameFor,
} from '../src/commands.ts'
import type { PromptTerminal } from '../src/hidden-prompt.ts'
import { browserRequest } from '../src/testing/helpers.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'a long enough password for ada' // trufflehog:ignore
const COMMON = 'password1234' // trufflehog:ignore
const EMAIL = 'ada.lovelace@acme.test'
const APP = 'http://localhost:3000'

/** The Recommended sign-in features (email verification on) and the skeleton's two roles. */
const AUTH_CONFIG = (passwords = '') => `export default {
  features: { password: true, emailVerification: true, passwordReset: true },
  roles: {
    admin: { scope: 'global', permissions: ['*'] },
    member: { scope: 'global', permissions: ['*.viewAny'] },
  },${passwords}
}
`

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
  readonly written: string[] = []
  readonly output = { write: (text: string) => void this.written.push(text) }
  private readonly answers: string[]
  constructor(answers: string[] = []) {
    super()
    this.answers = answers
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

/** A new SQLite app (skeleton config files), migrated, with no account yet. */
function app(passwords = ''): string {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-create-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(join(root, 'config', 'auth.ts'), AUTH_CONFIG(passwords))
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=${APP}\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  return root
}

function cli(
  root: string,
  flags: Record<string, string | boolean | string[]> = {},
  extra: Pick<AuthCommandContext, 'globals'> = {},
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

/** Sign in through the app's own engine: the error code, or 'ok'. */
async function signIn(root: string, password = PASSWORD): Promise<string> {
  const idp = await openIdentityAdmin({ root })
  try {
    const result = await idp.engine.signIn(
      { email: EMAIL, password },
      browserRequest(APP, {
        method: 'POST',
        ip: `203.0.113.${Math.floor(Math.random() * 200) + 1}`,
      }),
    )
    return result.ok ? 'ok' : result.error.code
  } finally {
    await idp.close()
  }
}

/** The account's global roles and whether its address is confirmed, from the app's engine. */
async function account(root: string): Promise<{ roles: readonly string[]; verified: boolean }> {
  const idp = await openIdentityAdmin({ root })
  try {
    const found = await idp.engine.findUserAsSystem({ email: EMAIL })
    if (!found.ok || !found.value) throw new Error('no account')
    const db = new DatabaseSync(join(root, 'database', 'database.sqlite'), { readOnly: true })
    try {
      const row = db
        .prepare('SELECT email_verified_at AS v FROM users WHERE email = ?')
        .get(EMAIL) as { v: unknown } | undefined
      const roles = db
        .prepare(
          'SELECT role FROM user_roles WHERE user_id = (SELECT id FROM users WHERE email = ?) ORDER BY role',
        )
        .all(EMAIL)
        .map((r) => String((r as { role: unknown }).role))
      return { roles, verified: row?.v !== null && row?.v !== undefined }
    } finally {
      db.close()
    }
  } finally {
    await idp.close()
  }
}

async function noAccount(root: string): Promise<boolean> {
  const idp = await openIdentityAdmin({ root })
  try {
    const found = await idp.engine.findUserAsSystem({ email: EMAIL })
    return found.ok && found.value === null
  } finally {
    await idp.close()
  }
}

// Each case migrates a fresh SQLite app and hashes real passwords (scrypt).
describe('auth:user:create', { timeout: 90_000 }, () => {
  test('flags: --email, --name, a repeatable --role, --verified, --password-env, --allow-root; no password flag; node strut in every usage line', () => {
    const c = command('auth:user:create')
    expect(Object.keys(c.flags ?? {}).sort()).toEqual([
      'allow-root',
      'email',
      'name',
      'password-env',
      'role',
      'verified',
    ])
    expect(c.flags?.['role']).toMatchObject({ type: 'string', multiple: true })
    expect(c.flags?.['verified']).toMatchObject({ type: 'boolean' })
    expect(c.examples?.every((e) => e.startsWith('node strut auth:user:create'))).toBe(true)
  })

  test('F-26: no --email is a usage error that says node strut (never sv), and --name is optional', async () => {
    const { ctx, lines } = cli(app())
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode).toBe(2)
    expect(lines.join('\n')).toContain('Usage: node strut auth:user:create --email <email>')
    expect(lines.join('\n')).toContain('[--name <name>]')
    expect(lines.join('\n')).not.toMatch(/\bsv /)
    // The team commands run only with teams on (N-17), so their usage line needs a teams app.
    const teams = app()
    writeFileSync(join(teams, 'config', 'tenancy.ts'), 'export default { enabled: true }\n')
    for (const name of ['tenant:create', 'tenant:member:add']) {
      const other = cli(teams)
      await command(name).run(other.ctx)
      expect(other.lines.join('\n')).toContain('Usage: node strut ')
    }
  })

  test('G-12: --role admin --verified makes an account that signs in straight away', async () => {
    const root = app()
    process.env['SV_PW_NEW'] = PASSWORD
    const { ctx, lines } = cli(root, {
      email: EMAIL,
      role: ['admin'],
      verified: true,
      'password-env': 'SV_PW_NEW',
    })
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(lines.join('\n')).toMatch(/Created ada\.lovelace@acme\.test \(.+\)\. Roles: admin\./)
    expect(result?.data).toMatchObject({ email: EMAIL, roles: ['admin'], verified: true })
    expect(await account(root)).toEqual({ roles: ['admin'], verified: true })
    expect(await signIn(root)).toBe('ok')
    // Never printed, never returned.
    expect(JSON.stringify({ lines, data: result?.data })).not.toContain(PASSWORD)
  })

  test('a single --role value (a string, as one flag gives it) and several roles both work', async () => {
    const root = app()
    process.env['SV_PW_NEW'] = PASSWORD
    const result = await command('auth:user:create').run(
      cli(root, { email: EMAIL, role: ['member', 'admin'], 'password-env': 'SV_PW_NEW' }).ctx,
    )
    expect(result?.exitCode).toBeUndefined()
    expect((await account(root)).roles).toEqual(['admin', 'member'])
    const other = app()
    await command('auth:user:create').run(
      cli(other, { email: EMAIL, role: 'member', 'password-env': 'SV_PW_NEW' }).ctx,
    )
    expect((await account(other)).roles).toEqual(['member'])
  })

  test('without --verified or --role: the name defaults, and the output says why sign-in waits and which roles exist', async () => {
    const root = app()
    process.env['SV_PW_NEW'] = PASSWORD
    const { ctx, lines } = cli(root, { email: EMAIL, 'password-env': 'SV_PW_NEW' })
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    const text = lines.join('\n')
    expect(text).toContain('Roles: none.')
    expect(text).toContain('must confirm the address before signing in. Pass --verified')
    expect(text).toContain('Give one with --role (this app has: admin, member)')
    expect(await account(root)).toEqual({ roles: [], verified: false })
    expect(await signIn(root)).toBe('email_not_verified')
    const idp = await openIdentityAdmin({ root })
    try {
      const found = await idp.engine.findUserAsSystem({ email: EMAIL })
      expect(found.ok && found.value?.name).toBe('ada.lovelace')
    } finally {
      await idp.close()
    }
  })

  test('an unknown role is refused before anything is written (exit 3, the roles listed)', async () => {
    const root = app()
    process.env['SV_PW_NEW'] = PASSWORD
    const { ctx, lines } = cli(root, {
      email: EMAIL,
      role: ['owner'],
      'password-env': 'SV_PW_NEW',
    })
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode).toBe(3)
    expect(lines.join('\n')).toContain('Unknown role: owner. The roles of this app')
    expect(lines.join('\n')).toContain('admin, member')
    expect(await noAccount(root)).toBe(true)
  })

  test('an email that already has an account: exit 4, asked for no password, pointed at auth:user:password', async () => {
    const root = app()
    process.env['SV_PW_NEW'] = PASSWORD
    await command('auth:user:create').run(
      cli(root, { email: EMAIL, 'password-env': 'SV_PW_NEW' }).ctx,
    )
    const tty = new FakeTty([])
    const { ctx, lines } = cli(root, { email: EMAIL })
    const result = await createUserCreateCommand(() => tty.terminal()).run(ctx)
    expect(result?.exitCode).toBe(4)
    expect(tty.written).toEqual([])
    expect(lines.join('\n')).toContain('node strut auth:user:password ada.lovelace@acme.test')
  })

  test('in a terminal: the password is asked twice and never echoed; a mismatch changes nothing', async () => {
    const root = app()
    const tty = new FakeTty([`${PASSWORD}\r`, `${PASSWORD}\n`])
    const { ctx, lines } = cli(root, { email: EMAIL, verified: true })
    const result = await createUserCreateCommand(() => tty.terminal()).run(ctx)
    expect(result?.exitCode, lines.join('\n')).toBeUndefined()
    expect(tty.written.join('')).toContain('Password for the new account ada.lovelace@acme.test')
    expect(tty.written.join('')).not.toContain(PASSWORD)
    expect(await signIn(root)).toBe('ok')

    const other = app()
    const wrong = new FakeTty([`${PASSWORD}\r`, 'something else\r'])
    const mismatch = await createUserCreateCommand(() => wrong.terminal()).run(
      cli(other, { email: EMAIL }).ctx,
    )
    expect(mismatch?.exitCode).toBe(3)
    expect(await noAccount(other)).toBe(true)
  })

  test('no terminal and no --password-env: a usage error, nothing written', async () => {
    const root = app()
    const { ctx, lines } = cli(root, { email: EMAIL }, { globals: { interactive: false } })
    const result = await createUserCreateCommand(() => new FakeTty().terminal()).run(ctx)
    expect(result?.exitCode).toBe(2)
    expect(lines.join('\n')).toContain('--password-env <VAR>')
    expect(await noAccount(root)).toBe(true)
  })

  test('#142: a common password is refused by default (exit 3), and allowed when the app turns the check off', async () => {
    process.env['SV_PW_NEW'] = COMMON
    const root = app()
    const { ctx, lines } = cli(root, { email: EMAIL, verified: true, 'password-env': 'SV_PW_NEW' })
    const result = await command('auth:user:create').run(ctx)
    expect(result?.exitCode).toBe(3)
    expect(lines.join('\n')).toContain('common or breached')
    expect(await noAccount(root)).toBe(true)

    const off = app('\n  passwords: { rejectCommon: false },')
    const allowed = await command('auth:user:create').run(
      cli(off, { email: EMAIL, verified: true, 'password-env': 'SV_PW_NEW' }).ctx,
    )
    expect(allowed?.exitCode).toBeUndefined()
    expect(await signIn(off, COMMON)).toBe('ok')
  })

  test('defaultNameFor: the part before the last @, or the whole text without one', () => {
    expect(defaultNameFor('ada.lovelace@acme.test')).toBe('ada.lovelace')
    expect(defaultNameFor('"a@b"@acme.test')).toBe('"a@b"')
    expect(defaultNameFor('@acme.test')).toBe('@acme.test')
  })
})
