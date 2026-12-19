/**
 * The team commands (`tenant:create`, `tenant:member:add`) in apps with teams on and off.
 *
 * Found in the 2026-12-13 acceptance run (N-17): an app created with teams off listed both
 * commands, and running one created a tenant the app never scopes by. The CLI loads a package's
 * commands once, before any app config is read, and lists them without asking the package, so the
 * commands cannot be registered conditionally: they are hidden from `node strut list`, and with
 * teams off they refuse to run (exit 3), change nothing, and say how to turn teams on. Since 0.5.3
 * (B-08) `hidden` is read when `node strut list` asks, from the project's `config/tenancy.ts`. Every test
 * runs on a new app's real config files (the skeleton's `defineConfig` files, SQLite), through the
 * same path the CLI takes.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { openIdentityAdmin } from '../src/admin.ts'
import commands, { type AuthCommandContext, tenancyListed } from '../src/commands.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'
import { writeSkeletonConfig } from './support/skeleton-config.ts'

const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}` // trufflehog:ignore
const PASSWORD = 'a long enough password for olivia' // trufflehog:ignore
const OWNER = 'olivia@acme.test'
const MEMBER = 'vic@acme.test'
const TEAM_COMMANDS = ['tenant:create', 'tenant:member:add'] as const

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

/** How an app turns teams on: what the installer writes, or one of the two switches alone. */
interface Teams {
  /** `features.teams` in config/auth.ts. */
  readonly feature: boolean
  /** `enabled` in config/tenancy.ts; `undefined` writes no config/tenancy.ts at all. */
  readonly tenancy?: boolean
  /** `false`: skip the two accounts (for tests that only read the config files). */
  readonly accounts?: boolean
}

/** A new SQLite app (skeleton config files), migrated, with two accounts and no tenant yet. */
async function app(teams: Teams): Promise<string> {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-teams-'))
  dirs.push(root)
  writeSkeletonConfig(root, { connection: 'sqlite' })
  mkdirSync(join(root, 'database'), { recursive: true })
  writeFileSync(
    join(root, 'config', 'auth.ts'),
    `export default {
  features: { password: true, teams: ${teams.feature} },
  roles: {
    admin: { scope: 'global', permissions: ['*'] },
    owner: { scope: 'tenant', permissions: ['*'] },
    member: { scope: 'tenant', permissions: ['*.viewAny'] },
  },
}
`,
  )
  if (teams.tenancy !== undefined)
    writeFileSync(
      join(root, 'config', 'tenancy.ts'),
      `export default { enabled: ${teams.tenancy}, column: 'tenant_id' }\n`,
    )
  writeFileSync(
    join(root, '.env'),
    `APP_KEY=${APP_KEY}\nAPP_ENV=local\nAPP_URL=http://localhost:3000\nDB_CONNECTION=sqlite\n`,
  )
  sqliteWithAuthSchema(join(root, 'database', 'database.sqlite')).close()
  // Accounts cost two password hashes and a config load; tests that only read files skip them.
  if (teams.accounts === false) return root
  const idp = await openIdentityAdmin({ root })
  try {
    await idp.ensureUser({ email: OWNER, name: 'Olivia', password: PASSWORD })
    await idp.ensureUser({ email: MEMBER, name: 'Vic', password: PASSWORD })
  } finally {
    await idp.close()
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

function command(name: string) {
  const found = commands.find((c) => c.name === name)
  if (!found) throw new Error(name)
  return found
}

/** Complete, valid flags for each team command, so only the teams switch decides. */
const FLAGS: Record<(typeof TEAM_COMMANDS)[number], Record<string, string>> = {
  'tenant:create': { name: 'Acme', slug: 'acme', owner: OWNER },
  'tenant:member:add': { tenant: 'acme', email: MEMBER, role: 'member' },
}

/** Does the app have a tenant with this slug? */
async function hasTenant(root: string, slug: string): Promise<boolean> {
  const idp = await openIdentityAdmin({ root })
  try {
    const found = await idp.engine.findTenantAsSystem({ slug })
    return found.ok && found.value !== null && found.value !== undefined
  } finally {
    await idp.close()
  }
}

describe('N-17: team commands follow the teams switch', () => {
  test('their help says they are for teams; every other auth command stays listed', () => {
    for (const name of TEAM_COMMANDS) {
      const c = command(name)
      expect(c.description).toMatch(/teams only/)
      expect(c.details).toMatch(/features\.teams in config\/auth\.ts/)
      expect(c.details).toMatch(/enabled in config\/tenancy\.ts/)
      expect(c.details).toMatch(/Listed by node strut list only in an app with teams on/)
    }
    for (const c of commands.filter((x) => !x.name.startsWith('tenant:')))
      expect(c.hidden).toBeUndefined()
  })

  test('B-08: node strut list shows them in a teams app, and only there (read when asked)', async () => {
    const on = await app({ feature: true, tenancy: true, accounts: false })
    const off = await app({ feature: false, tenancy: false, accounts: false })
    const none = await app({ feature: false, accounts: false })
    // A project is a folder with config/ and a package.json (the skeleton writes both).
    for (const root of [on, off, none])
      writeFileSync(join(root, 'package.json'), '{"type":"module"}\n')
    const cwd = vi.spyOn(process, 'cwd')
    try {
      for (const [root, hidden] of [
        [on, false],
        [off, true],
        [none, true],
      ] as const) {
        // From the project root and from a folder inside it, as `node strut` may run.
        for (const where of [root, join(root, 'database')]) {
          cwd.mockReturnValue(where)
          for (const name of TEAM_COMMANDS)
            expect(command(name).hidden, `${where} ${name}`).toBe(hidden)
        }
      }
      // Outside any project: hidden.
      cwd.mockReturnValue(tmpdir())
      expect(command('tenant:create').hidden).toBe(true)
    } finally {
      cwd.mockRestore()
    }
    expect(tenancyListed(on)).toBe(true)
    expect(tenancyListed(off)).toBe(false)
    expect(tenancyListed(undefined)).toBe(false)
  })

  test('teams off (the skeleton default): each refuses with exit 3, says how to turn teams on, and writes nothing', async () => {
    const root = await app({ feature: false, tenancy: false })
    for (const name of TEAM_COMMANDS) {
      const { ctx, lines } = cli(root, FLAGS[name])
      expect((await command(name).run(ctx))?.exitCode).toBe(3)
      const text = lines.join('\n')
      expect(text).toContain(`node strut ${name} manages teams, and teams are off in this app.`)
      expect(text).toContain('set features.teams to true in config/auth.ts')
      expect(text).toContain('enabled to true in config/tenancy.ts')
      expect(text).toContain('node strut migrate')
      expect(text).toContain('Nothing was changed.')
      expect(text).not.toContain('Usage:')
    }
    expect(await hasTenant(root, 'acme')).toBe(false)
  })

  test('teams off: the refusal comes before the flags are checked (no usage line for a command that cannot run)', async () => {
    const root = await app({ feature: false })
    for (const name of TEAM_COMMANDS) {
      const { ctx, lines } = cli(root)
      expect((await command(name).run(ctx))?.exitCode).toBe(3)
      expect(lines.join('\n')).toContain('teams are off in this app')
    }
  })

  test('teams on (what the installer writes): tenant:create and tenant:member:add work', async () => {
    const root = await app({ feature: true, tenancy: true })
    const create = cli(root, FLAGS['tenant:create'])
    expect((await command('tenant:create').run(create.ctx))?.exitCode).toBeUndefined()
    expect(create.lines.join('\n')).toMatch(/^Tenant acme \(/)
    expect(await hasTenant(root, 'acme')).toBe(true)
    const add = cli(root, FLAGS['tenant:member:add'])
    expect((await command('tenant:member:add').run(add.ctx))?.exitCode).toBeUndefined()
    expect(add.lines).toEqual([`${MEMBER} is now member in acme`])
  })

  test('either switch alone turns teams on (the engine rule): the command runs on to its usage check', async () => {
    for (const teams of [{ feature: true }, { feature: false, tenancy: true }] satisfies Teams[]) {
      const root = await app(teams)
      for (const name of TEAM_COMMANDS) {
        const { ctx, lines } = cli(root)
        expect((await command(name).run(ctx))?.exitCode).toBe(2)
        expect(lines.join('\n')).toContain(`Usage: node strut ${name} `)
      }
    }
  })
})
