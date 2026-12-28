/**
 * The guards every command that writes credentials shares (command-support.ts, password-source.ts):
 *
 * - as root it refuses (exit 3) before opening anything, unless `--allow-root` (then it warns):
 *   files it creates (SQLite journals, logs) would belong to root and lock the app out of them.
 *   ONE helper (`refuseRoot`) and one flag definition serve every such command.
 * - a `--password-env` NAME that a `.env` file also defines is refused (exit 2) before the
 *   database is opened.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, test } from 'vitest'
import { ALLOW_ROOT_FLAG, refuseRoot } from '../src/command-support.ts'
import commands, { type AuthCommand, type AuthCommandContext } from '../src/commands.ts'
import { createRecoverCommand } from '../src/recover-command.ts'

/** The commands that open the app's database through the admin API: each must refuse root. */
const CREDENTIAL_COMMANDS = [
  'auth:user:create',
  'auth:user:password',
  'auth:token:create',
  'auth:token:list',
  'auth:token:revoke',
  'tenant:create',
  'tenant:member:add',
  'auth:recover',
  'auth:kit',
] as const

/** Flags that get each command past its usage checks (so the root check is what stops it). */
const FLAGS: Record<(typeof CREDENTIAL_COMMANDS)[number], AuthCommandContext['flags']> = {
  'auth:user:create': { email: 'ada@acme.test', 'password-env': 'SV_CG_UNSET' },
  'auth:user:password': { email: 'ada@acme.test', 'password-env': 'SV_CG_UNSET' },
  'auth:token:create': { email: 'ada@acme.test', name: 'CI' },
  'auth:token:list': { email: 'ada@acme.test' },
  'auth:token:revoke': { email: 'ada@acme.test', id: 'x' },
  'tenant:create': { name: 'Acme', slug: 'acme', owner: 'ada@acme.test' },
  'tenant:member:add': { tenant: 'acme', email: 'ada@acme.test', role: 'member' },
  'auth:recover': { email: 'ada@acme.test', 'sign-out': true, yes: true },
  'auth:kit': { confirm: true },
}

const realGetuid = Object.getOwnPropertyDescriptor(process, 'getuid')
const dirs: string[] = []

/** Pretend the process runs with this uid (also on Windows, which has no getuid). */
function runAs(uid: number): void {
  Object.defineProperty(process, 'getuid', { value: () => uid, configurable: true, writable: true })
}

afterEach(() => {
  if (realGetuid) Object.defineProperty(process, 'getuid', realGetuid)
  else Reflect.deleteProperty(process, 'getuid')
  delete process.env['SV_CG_PASSWORD']
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function find(name: string): AuthCommand {
  const command = commands.find((c) => c.name === name)
  if (!command) throw new Error(`${name} is not contributed`)
  return command
}

/** Run a command; `requireProject` returns `root`, or throws when none is given (nothing opened). */
async function run(command: AuthCommand, flags: AuthCommandContext['flags'], root?: string) {
  const lines: string[] = []
  let projectLookups = 0
  const ctx: AuthCommandContext = {
    flags,
    globals: { interactive: false },
    requireProject: () => {
      projectLookups++
      if (root === undefined) throw new Error('the project was opened')
      return { root }
    },
    out: {
      line: (t = '') => void lines.push(t),
      success: (t) => void lines.push(t),
      info: (t) => void lines.push(t),
      warn: (t) => void lines.push(t),
    },
  }
  try {
    const result = await command.run(ctx)
    return { exitCode: result?.exitCode, text: lines.join('\n'), projectLookups }
  } catch (error) {
    return { exitCode: undefined, text: lines.join('\n'), projectLookups, error }
  }
}

describe('running as root', () => {
  test.each(CREDENTIAL_COMMANDS)('%s refuses before opening anything', async (name) => {
    runAs(0)
    const { exitCode, text, projectLookups } = await run(find(name), FLAGS[name])
    expect(exitCode).toBe(3)
    expect(text).toContain(`${name} is running as root`)
    expect(text).toContain(`sudo -u <app-user> node strut ${name}`)
    expect(text).toContain('Nothing was changed.')
    expect(projectLookups).toBe(0)
  })

  test.each(CREDENTIAL_COMMANDS)('%s declares the one shared --allow-root flag', (name) => {
    expect(find(name).flags?.['allow-root']).toBe(ALLOW_ROOT_FLAG['allow-root'])
  })

  test('with --allow-root it warns and goes on', async () => {
    runAs(0)
    const outcome = await run(find('auth:token:revoke'), {
      ...FLAGS['auth:token:revoke'],
      'allow-root': true,
    })
    expect(outcome.text).not.toContain('is running as root')
    expect(outcome.text).toContain('Running as root (--allow-root)')
    // It went on to open the project (which this test does not give it).
    expect(outcome.projectLookups).toBe(1)
  })

  test('refuseRoot: not root goes on silently; root without the flag refuses; with it warns', () => {
    const warned: string[] = []
    const ctx = (flags: AuthCommandContext['flags']): AuthCommandContext => ({
      flags,
      requireProject: () => ({ root: '/nowhere' }),
      out: {
        line: () => undefined,
        success: () => undefined,
        info: () => undefined,
        warn: (t) => void warned.push(t),
      },
    })
    expect(refuseRoot(ctx({}), 'x', () => false)).toBeUndefined()
    expect(warned).toEqual([])
    expect(refuseRoot(ctx({}), 'x', () => true)).toEqual({ exitCode: 3 })
    expect(refuseRoot(ctx({ 'allow-root': true }), 'x', () => true)).toBeUndefined()
    expect(warned.at(-1)).toContain('--allow-root')
  })

  test.each(['install:auth', 'auth:migration'])(
    '%s only writes project source files and keeps no root check',
    (name) => {
      expect(find(name).flags?.['allow-root']).toBeUndefined()
    },
  )
})

describe('--password-env named in a .env file', () => {
  function project(env: string): string {
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-guards-'))
    dirs.push(root)
    writeFileSync(join(root, '.env'), env)
    return root
  }

  test.each([
    ['auth:user:create', { email: 'ada@acme.test' }],
    ['auth:user:password', { email: 'ada@acme.test' }],
    ['auth:recover', { email: 'ada@acme.test', 'reset-password': true, yes: true }],
  ] as const)('%s refuses (exit 2) before the database is opened', async (name, flags) => {
    runAs(1000)
    const root = project('SV_CG_PASSWORD=from-the-file\n')
    process.env['SV_CG_PASSWORD'] = 'from-the-file'
    const command =
      name === 'auth:recover' ? createRecoverCommand({ isRoot: () => false }) : find(name)
    const { exitCode, text, projectLookups } = await run(
      command,
      { ...flags, 'password-env': 'SV_CG_PASSWORD' },
      root,
    )
    expect(exitCode).toBe(2)
    expect(text).toContain('SV_CG_PASSWORD is also defined in .env')
    expect(text).not.toContain('from-the-file')
    // Only the .env check looked the project up; nothing was opened after it.
    expect(projectLookups).toBe(1)
  })
})
