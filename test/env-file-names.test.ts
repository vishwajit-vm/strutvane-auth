/**
 * `--password-env` refuses a NAME that one of the project's `.env` files also defines
 * (env-file-names.ts, password-source.ts): the CLI loads those files into the environment, so the
 * password could be coming from a file instead of from the one run it was meant for.
 */
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { afterEach, describe, expect, test } from 'vitest'
import { passwordMessage } from '../src/command-messages.ts'
import { envFilesDefining } from '../src/env-file-names.ts'
import type { PromptTerminal } from '../src/hidden-prompt.ts'
import { passwordSource } from '../src/password-source.ts'

const SECRET = 'a long password from the shell 31' // trufflehog:ignore
const FILE_VALUE = 'a long password kept in a file 47' // trufflehog:ignore

const dirs: string[] = []
afterEach(() => {
  delete process.env['SV_EF_TEST']
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'sv-auth-envfiles-'))
  dirs.push(root)
  for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text)
  return root
}

const terminal = (): PromptTerminal => {
  const input = Object.assign(new PassThrough(), { isTTY: false })
  return { input, output: { write: () => undefined } } as unknown as PromptTerminal
}

describe('envFilesDefining', () => {
  test('finds the name in .env and every .env.* file, sorted; an empty value counts', () => {
    const root = project({
      '.env': `APP_KEY=x\nSV_EF_TEST=${FILE_VALUE}\n`,
      '.env.local': 'SV_EF_TEST=\n',
      '.env.production': 'export SV_EF_TEST=1\n',
      '.env.example': '# SV_EF_TEST=commented out\nOTHER=1\n',
      'env.txt': 'SV_EF_TEST=not an env file\n',
    })
    expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual(['.env', '.env.local', '.env.production'])
  })

  test('matches the whole name only, and looks at keys, not values', () => {
    const root = project({ '.env': 'SV_EF_TEST_OLD=1\nNOTE=SV_EF_TEST=1\nXSV_EF_TEST=2\n' })
    expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual([])
  })

  test('a directory named like an env file, a missing root and no files give nothing', () => {
    const root = project({})
    mkdirSync(join(root, '.env.d'))
    expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual([])
    expect(envFilesDefining(join(root, 'missing'), 'SV_EF_TEST')).toEqual([])
  })

  test.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'an unreadable file is skipped (this process could not have loaded it either)',
    () => {
      const root = project({ '.env': 'SV_EF_TEST=1\n' })
      chmodSync(join(root, '.env'), 0o000)
      expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual([])
    },
  )
})

describe('envFilesDefining leans wide', () => {
  test('a UTF-8 byte order mark before the first name does not hide it', () => {
    const root = project({ '.env': '\uFEFFSV_EF_TEST=1\n' })
    expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual(['.env'])
  })

  test('file names match in any case (.ENV is .env on Windows and macOS)', () => {
    const root = project({ '.ENV.staging': 'SV_EF_TEST=1\n' })
    expect(envFilesDefining(root, 'SV_EF_TEST')).toEqual(['.ENV.staging'])
  })

  test('variable names ignore case where the environment does (Windows), and only there', () => {
    const root = project({ '.env': 'SV_EF_TEST=1\n' })
    expect(envFilesDefining(root, 'sv_ef_test', { ignoreKeyCase: true })).toEqual(['.env'])
    expect(envFilesDefining(root, 'sv_ef_test', { ignoreKeyCase: false })).toEqual([])
    expect(envFilesDefining(root, 'sv_ef_test')).toEqual(
      process.platform === 'win32' ? ['.env'] : [],
    )
  })
})

describe('passwordSource with projectRoot', () => {
  test('a NAME a .env file defines is refused with the file names, never a value', async () => {
    const root = project({ '.env': `SV_EF_TEST=${FILE_VALUE}\n`, '.env.local': 'SV_EF_TEST=\n' })
    process.env['SV_EF_TEST'] = FILE_VALUE
    const source = await passwordSource({
      envName: 'SV_EF_TEST',
      terminal,
      forgetEnv: true,
      projectRoot: () => root,
    })
    expect(source).toEqual({
      kind: 'refused',
      refused: 'env_in_file',
      values: { name: 'SV_EF_TEST', files: '.env, .env.local' },
    })
    // Still removed from the process: nothing started later inherits it.
    expect(process.env['SV_EF_TEST']).toBeUndefined()
    if (source.kind !== 'refused') throw new Error('not refused')
    const text = passwordMessage(source.refused, source.values)
    expect(text).toContain('SV_EF_TEST is also defined in .env, .env.local')
    expect(text).toContain('Nothing was changed.')
    expect(text).not.toContain(FILE_VALUE)
  })

  test.skipIf(process.platform === 'win32')(
    'file names are printed through the terminal sanitiser',
    async () => {
      const root = project({ '.env.\u001b[2Jx': 'SV_EF_TEST=1\n' })
      const source = await passwordSource({
        envName: 'SV_EF_TEST',
        terminal,
        projectRoot: () => root,
      })
      expect(source).toMatchObject({ values: { files: '.env.?[2Jx' } })
    },
  )

  test('a NAME no .env file defines is read from the environment as before', async () => {
    const root = project({ '.env': 'APP_KEY=x\n' })
    process.env['SV_EF_TEST'] = SECRET
    expect(
      await passwordSource({ envName: 'SV_EF_TEST', terminal, projectRoot: () => root }),
    ).toEqual({ kind: 'given', password: SECRET })
  })

  test('the project is looked up only when --password-env is used', async () => {
    let looked = 0
    const source = await passwordSource({
      stdin: true,
      terminal,
      readStdin: async () => `${SECRET}\n`,
      projectRoot: () => {
        looked++
        return '/nowhere'
      },
    })
    expect(source).toEqual({ kind: 'given', password: SECRET })
    expect(looked).toBe(0)
  })
})
