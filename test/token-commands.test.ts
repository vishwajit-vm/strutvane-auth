/**
 * `node strut auth:token:create|list|revoke` (acceptance run of 2026-12-15, B-16): an operator
 * gets a first API token without hand-crafting four HTTP calls (sign in, XSRF cookie,
 * confirm-password, create). The token is printed once and works at once; the settings route's
 * rules apply; an id that is not this account's token changes nothing. Also B-09: in a teams app
 * `auth:user:create` says when the new account is in no team. Every test runs on a new app's real
 * config files (the skeleton's `defineConfig` files, SQLite), through the same path the CLI takes.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import commands, { type AuthCommandContext } from '../src/commands.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 9).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'a long enough password for the ci user' // trufflehog:ignore
const CI = 'ci@acme.test'
const OTHER = 'olivia@acme.test'
const APP = 'http://localhost:3000'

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

interface AppOptions {
  readonly apiTokens?: boolean
  readonly teams?: boolean
}

/** A new SQLite app (skeleton config files), migrated, with two accounts. */
async function app(options: AppOptions = {}): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-tokens-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(
    join(root, 'config', 'auth.ts'),
    `export default {
  features: { password: true, apiTokens: ${options.apiTokens ?? true}, teams: ${options.teams ?? false} },
  tokens: { abilities: ['invoice.*', 'report.view'], maxExpiryDays: 30 },
  roles: {
    admin: { scope: 'global', permissions: ['*'] },
    member: { scope: 'tenant', permissions: ['*.viewAny'] },
  },
}
`,
  )
  if (options.teams)
    writeFileSync(
      join(root, 'config', 'tenancy.ts'),
      `export default {\n  enabled: true,\n  column: 'tenant_id',\n}\n`,
    )
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=${APP}\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  const idp = await openIdentityAdmin({ root })
  try {
    await idp.ensureUser({ email: CI, name: 'CI', password: PASSWORD })
    await idp.ensureUser({ email: OTHER, name: 'Olivia', password: PASSWORD })
  } finally {
    await idp.close()
  }
  return root
}

/** A CLI context that records every line, with `raw` (stdout as given) kept apart. */
function cli(
  root: string,
  input: { flags?: Record<string, unknown>; args?: Record<string, unknown> } = {},
) {
  const lines: string[] = []
  const raw: string[] = []
  const ctx: AuthCommandContext = {
    flags: input.flags ?? {},
    ...(input.args ? { args: input.args } : {}),
    requireProject: () => ({ root }),
    out: {
      line: (t = '') => void lines.push(t),
      success: (t) => void lines.push(t),
      info: (t) => void lines.push(t),
      warn: (t) => void lines.push(t),
      raw: (t) => void raw.push(t),
    },
  } as AuthCommandContext
  return { ctx, lines, raw }
}

function command(name: string) {
  const found = commands.find((c) => c.name === name)
  if (!found) throw new Error(name)
  return found
}

/** Who a bearer token authenticates as in this app right now (`null`: nobody). */
async function whoIs(root: string, token: string): Promise<string | null> {
  const idp = await openIdentityAdmin({ root })
  try {
    const request = new Request(`${APP}/api/invoices`, {
      headers: { authorization: `Bearer ${token}` },
    })
    return (await idp.engine.authenticate(request)).actor?.id ?? null
  } finally {
    await idp.close()
  }
}

async function userId(root: string, email: string): Promise<string> {
  const idp = await openIdentityAdmin({ root })
  try {
    const found = await idp.engine.findUserAsSystem({ email })
    if (!found.ok || !found.value) throw new Error(`no account ${email}`)
    return found.value.id
  } finally {
    await idp.close()
  }
}

/** Create a token through the command; returns its plain text and the command's data. */
async function create(root: string, email: string, flags: Record<string, unknown> = {}) {
  const run = cli(root, { args: { email }, flags: { name: 'Nightly export', ...flags } })
  const result = (await command('auth:token:create').run(run.ctx)) as {
    exitCode?: number
    data?: { id: string; plainText: string; abilities: string[]; expiresAt: number }
  }
  return { ...run, result }
}

describe('B-16: auth:token:create', () => {
  test('prints the token once, on its own line; it works at once as its account', async () => {
    const root = await app()
    const { result, lines, raw } = await create(root, CI)
    expect(result.exitCode).toBeUndefined()
    const plainText = result.data?.plainText ?? ''
    expect(plainText).toMatch(/^svp_/)
    expect(raw).toEqual([plainText])
    // Every other line names the token by id only.
    expect(lines.join('\n')).not.toContain(plainText)
    expect(lines.join('\n')).toContain(
      `Created token "Nightly export" (${result.data?.id}) for ${CI}`,
    )
    expect(lines.join('\n')).toContain('This is the only time the token is shown')
    // Default abilities: every pattern the app allows; default expiry within the app's maximum.
    expect(result.data?.abilities).toEqual(['invoice.*', 'report.view'])
    expect(await whoIs(root, plainText)).toBe(await userId(root, CI))
  })

  test("the email may be a flag; abilities and expiry within the app's limits are kept", async () => {
    const root = await app()
    const run = cli(root, {
      flags: { email: CI, name: 'Reports', ability: ['report.view'], 'expires-in-days': '7' },
    })
    const result = (await command('auth:token:create').run(run.ctx)) as {
      data?: { abilities: string[]; expiresAt: number }
    }
    expect(result.data?.abilities).toEqual(['report.view'])
    const days = ((result.data?.expiresAt ?? 0) - Date.now()) / 86_400_000
    expect(days).toBeGreaterThan(6.9)
    expect(days).toBeLessThanOrEqual(7)
  })

  test.each([
    ['no name', { args: { email: CI }, flags: {} }, 2, 'Usage: node strut auth:token:create'],
    ['no email', { flags: { name: 'x' } }, 2, 'Usage: node strut auth:token:create'],
    [
      'a non-numeric expiry',
      { args: { email: CI }, flags: { name: 'x', 'expires-in-days': 'soon' } },
      2,
      'Usage:',
    ],
    [
      'an expiry past the app maximum',
      { args: { email: CI }, flags: { name: 'x', 'expires-in-days': '31' } },
      3,
      '--expires-in-days must be a whole number from 1 to 30',
    ],
    [
      'a zero expiry',
      { args: { email: CI }, flags: { name: 'x', 'expires-in-days': '0' } },
      3,
      '--expires-in-days must be a whole number from 1 to 30',
    ],
    [
      'an ability the app does not allow (escalation)',
      { args: { email: CI }, flags: { name: 'x', ability: ['*'] } },
      3,
      'tokens.abilities in config/auth.ts: invoice.*, report.view',
    ],
    [
      'a malformed ability',
      { args: { email: CI }, flags: { name: 'x', ability: ['invoice:view'] } },
      3,
      'Each --ability must be a pattern this app allows',
    ],
    [
      'a name longer than 100 characters',
      { args: { email: CI }, flags: { name: 'n'.repeat(101) } },
      3,
      'The token name must be 1 to 100 characters',
    ],
    [
      'an unknown account',
      { args: { email: 'nobody@acme.test' }, flags: { name: 'x' } },
      3,
      'nobody@acme.test',
    ],
  ])('refuses %s and writes nothing', async (_name, input, exitCode, message) => {
    const root = await app()
    const run = cli(root, input)
    const result = (await command('auth:token:create').run(run.ctx)) as { exitCode?: number }
    expect(result.exitCode).toBe(exitCode)
    expect(run.lines.join('\n')).toContain(message)
    expect(run.raw).toEqual([])
    const list = cli(root, { args: { email: CI } })
    const listed = (await command('auth:token:list').run(list.ctx)) as {
      data?: { tokens: unknown[] }
    }
    expect(listed.data?.tokens).toEqual([])
  })

  test('API tokens off: refused with how to turn them on', async () => {
    const root = await app({ apiTokens: false })
    for (const [name, input] of [
      ['auth:token:create', { args: { email: CI }, flags: { name: 'x' } }],
      ['auth:token:list', { args: { email: CI } }],
      ['auth:token:revoke', { args: { email: CI, id: 'x' } }],
    ] as const) {
      const run = cli(root, input)
      expect(((await command(name).run(run.ctx)) as { exitCode?: number }).exitCode, name).toBe(3)
      expect(run.lines.join('\n')).toContain('Set features.apiTokens to true in config/auth.ts')
    }
  })

  test('teams on: says to send X-Tenant-Id to reach team data', async () => {
    const root = await app({ teams: true })
    const { lines } = await create(root, CI)
    expect(lines.join('\n')).toContain('add X-Tenant-Id: <team id>')
    const plain = await app()
    expect((await create(plain, CI)).lines.join('\n')).not.toContain('X-Tenant-Id')
  })
})

describe('B-16: auth:token:list and auth:token:revoke', () => {
  test('list shows ids, names and abilities, never a secret; revoke stops the token at once', async () => {
    const root = await app()
    const { result } = await create(root, CI)
    const plainText = result.data?.plainText ?? ''
    const id = result.data?.id ?? ''
    const list = cli(root, { args: { email: CI } })
    const listed = (await command('auth:token:list').run(list.ctx)) as {
      data?: { tokens: Record<string, unknown>[] }
    }
    expect(listed.data?.tokens.map((t) => t['id'])).toEqual([id])
    const everything = JSON.stringify(listed.data) + list.lines.join('\n')
    expect(everything).not.toContain(plainText)
    expect(everything).not.toContain('digest')
    expect(list.lines.join('\n')).toContain('Nightly export')

    const revoke = cli(root, { args: { email: CI, id } })
    expect(
      ((await command('auth:token:revoke').run(revoke.ctx)) as { exitCode?: number }).exitCode,
    ).toBeUndefined()
    expect(revoke.lines.join('\n')).toContain(`Revoked token ${id} of ${CI}`)
    expect(await whoIs(root, plainText)).toBeNull()
    // Revoking it again changes nothing and says so.
    const again = cli(root, { args: { email: CI, id } })
    expect(
      ((await command('auth:token:revoke').run(again.ctx)) as { exitCode?: number }).exitCode,
    ).toBe(3)
    expect(again.lines.join('\n')).toContain(`${CI} has no token with the id ${id}`)
    // No tokens left: the list says so.
    const empty = cli(root, { args: { email: CI } })
    await command('auth:token:list').run(empty.ctx)
    expect(empty.lines).toEqual([`${CI} has no API tokens.`])
  })

  test("attack: one account's token id under another account's email is refused and keeps working", async () => {
    const root = await app()
    const { result } = await create(root, OTHER)
    const theirs = result.data?.id ?? ''
    const plainText = result.data?.plainText ?? ''
    const cross = cli(root, { args: { email: CI, id: theirs } })
    expect(
      ((await command('auth:token:revoke').run(cross.ctx)) as { exitCode?: number }).exitCode,
    ).toBe(3)
    expect(await whoIs(root, plainText)).toBe(await userId(root, OTHER))
    // Listing one account never shows another's tokens.
    const list = cli(root, { args: { email: CI } })
    const listed = (await command('auth:token:list').run(list.ctx)) as {
      data?: { tokens: unknown[] }
    }
    expect(listed.data?.tokens).toEqual([])
  })

  test('attack: a stored name with terminal escapes is printed inert', async () => {
    const root = await app()
    const { result } = await create(root, CI)
    // A row written before names were checked (or by another client).
    const db = new DatabaseSync(join(root, 'database', 'database.sqlite'))
    try {
      db.prepare('UPDATE personal_access_tokens SET name = ? WHERE id = ?').run(
        '\u001b]52;c;aGk=\u0007\u001b[2Kfake\u202e',
        result.data?.id ?? '',
      )
    } finally {
      db.close()
    }
    const list = cli(root, { args: { email: CI } })
    await command('auth:token:list').run(list.ctx)
    const text = list.lines.join('\n')
    // biome-ignore lint/suspicious/noControlCharactersInRegex: asserting they are gone.
    expect(text).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/)
    expect(text).toContain('?]52;c;aGk=??[2Kfake?')
  })

  test('usage errors exit 2 before the database is opened', async () => {
    const root = await app()
    const list = cli(root)
    expect(
      ((await command('auth:token:list').run(list.ctx)) as { exitCode?: number }).exitCode,
    ).toBe(2)
    expect(list.lines.join('\n')).toContain('Usage: node strut auth:token:list <email>')
    const revoke = cli(root, { args: { email: CI } })
    expect(
      ((await command('auth:token:revoke').run(revoke.ctx)) as { exitCode?: number }).exitCode,
    ).toBe(2)
    expect(revoke.lines.join('\n')).toContain(
      'Usage: node strut auth:token:revoke <email> <token-id>',
    )
  })
})

describe('B-09: auth:user:create in a teams app', () => {
  test('says when the new account is in no team, and how to add it', async () => {
    const root = await app({ teams: true })
    const run = cli(root, {
      flags: { email: 'new@acme.test', 'password-env': 'SV_TOKEN_TEST_PW', role: 'admin' },
    })
    process.env['SV_TOKEN_TEST_PW'] = PASSWORD
    try {
      const result = (await command('auth:user:create').run(run.ctx)) as { exitCode?: number }
      expect(result.exitCode).toBeUndefined()
    } finally {
      delete process.env['SV_TOKEN_TEST_PW']
    }
    const text = run.lines.join('\n')
    expect(text).toContain('new@acme.test is in no team yet')
    expect(text).toContain('node strut tenant:member:add')
    // Without teams nothing is said about teams.
    const plain = await app()
    const other = cli(plain, {
      flags: { email: 'new@acme.test', 'password-env': 'SV_TOKEN_TEST_PW', role: 'admin' },
    })
    process.env['SV_TOKEN_TEST_PW'] = PASSWORD
    try {
      await command('auth:user:create').run(other.ctx)
    } finally {
      delete process.env['SV_TOKEN_TEST_PW']
    }
    expect(other.lines.join('\n')).not.toContain('team')
  })
})
