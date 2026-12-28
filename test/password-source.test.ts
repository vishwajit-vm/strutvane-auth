/**
 * Where a new password comes from (password-source.ts), shared by `auth:user:create`,
 * `auth:user:password` and `auth:recover`: an environment variable's NAME, piped stdin or a hidden
 * prompt, never a flag. Also the terminal sanitiser (printable.ts) those commands print through.
 */
import { PassThrough } from 'node:stream'
import { afterEach, describe, expect, test } from 'vitest'
import type { PromptTerminal } from '../src/hidden-prompt.ts'
import { MAX_STDIN_BYTES, passwordSource, readPipedInput } from '../src/password-source.ts'
import { printable } from '../src/printable.ts'

const SECRET = 'a piped long password 12' // trufflehog:ignore

const terminal = (isTTY: boolean): (() => PromptTerminal) => {
  const input = Object.assign(new PassThrough(), { isTTY, setRawMode: () => input })
  return () => ({ input, output: { write: () => undefined } }) as unknown as PromptTerminal
}

afterEach(() => {
  delete process.env['SV_PS_TEST']
})

describe('passwordSource', () => {
  test('--password-env gives the value and, with forgetEnv, removes it from the process', async () => {
    process.env['SV_PS_TEST'] = SECRET
    expect(
      await passwordSource({ envName: 'SV_PS_TEST', terminal: terminal(false), forgetEnv: true }),
    ).toEqual({ kind: 'given', password: SECRET })
    expect(process.env['SV_PS_TEST']).toBeUndefined()
  })

  test('an empty or unset variable is refused with its name', async () => {
    expect(await passwordSource({ envName: 'SV_PS_TEST', terminal: terminal(false) })).toEqual({
      kind: 'refused',
      refused: 'env_empty',
      values: { name: 'SV_PS_TEST' },
    })
  })

  test('two sources at once are refused', async () => {
    expect(
      await passwordSource({ envName: 'SV_PS_TEST', stdin: true, terminal: terminal(false) }),
    ).toMatchObject({ kind: 'refused', refused: 'source_twice' })
  })

  test('--password-stdin takes the first line only, and refuses an empty one or a terminal', async () => {
    const piped = (text: string) => async () => text
    expect(
      await passwordSource({
        stdin: true,
        terminal: terminal(false),
        readStdin: piped(`${SECRET}\r\nrest`),
      }),
    ).toEqual({ kind: 'given', password: SECRET })
    expect(
      await passwordSource({ stdin: true, terminal: terminal(false), readStdin: piped('\nx') }),
    ).toMatchObject({ refused: 'stdin_empty' })
    expect(await passwordSource({ stdin: true, terminal: terminal(true) })).toMatchObject({
      refused: 'stdin_tty',
    })
  })

  test('--password-stdin refuses what nobody typed: a cut line, NULs, non-UTF-8, a read error', async () => {
    const from = (text: string) => async (): Promise<string> => text
    const read = (readStdin: () => Promise<string>) =>
      passwordSource({ stdin: true, terminal: terminal(false), readStdin })
    expect(await read(from('x'.repeat(MAX_STDIN_BYTES)))).toMatchObject({
      refused: 'stdin_truncated',
    })
    // A UTF-16LE file (Windows PowerShell 5.1 `>`) arrives with NULs between the characters.
    expect(await read(from('p\u0000w\u0000\n'))).toMatchObject({ refused: 'stdin_unreadable' })
    expect(await read(from('caf\uFFFD long password\n'))).toMatchObject({
      refused: 'stdin_unreadable',
    })
    expect(
      await read(async () => {
        throw new Error('broken pipe')
      }),
    ).toMatchObject({ refused: 'stdin_unreadable' })
    // A UTF-8 byte order mark is not part of the password.
    expect(await read(from(`\uFEFF${SECRET}\n`))).toEqual({ kind: 'given', password: SECRET })
  })

  test('no source: a prompt in a terminal, else source_missing (also with --no-interactive)', async () => {
    expect((await passwordSource({ terminal: terminal(true) })).kind).toBe('prompt')
    expect(await passwordSource({ terminal: terminal(false) })).toMatchObject({
      refused: 'source_missing',
    })
    expect(await passwordSource({ terminal: terminal(true), interactive: false })).toMatchObject({
      refused: 'source_missing',
    })
  })
})

describe('--password-stdin timeout', () => {
  test('a pipe that never writes is refused after the timeout (stdin_timeout), the stream released', async () => {
    const input = new PassThrough()
    const decided = await passwordSource({
      stdin: true,
      terminal: terminal(false),
      readStdin: (max, signal) => readPipedInput(input, max, signal),
      stdinTimeoutMs: 50,
    })
    expect(decided).toEqual({ kind: 'refused', refused: 'stdin_timeout', values: { seconds: 1 } })
    expect(input.listenerCount('data')).toBe(0)
    expect(input.isPaused()).toBe(true)
  })

  test('a reader that ignores the signal is still cut off', async () => {
    const decided = await passwordSource({
      stdin: true,
      terminal: terminal(false),
      readStdin: () => new Promise<string>(() => undefined),
      stdinTimeoutMs: 20,
    })
    expect(decided).toMatchObject({ refused: 'stdin_timeout' })
  })

  test('input in time is read as usual', async () => {
    const input = new PassThrough()
    const decided = passwordSource({
      stdin: true,
      terminal: terminal(false),
      readStdin: (max, signal) => readPipedInput(input, max, signal),
      stdinTimeoutMs: 5_000,
    })
    input.write(`${SECRET}
`)
    expect(await decided).toEqual({ kind: 'given', password: SECRET })
  })

  test('readPipedInput rejects at once on an already-aborted signal', async () => {
    const input = new PassThrough()
    await expect(
      readPipedInput(input, MAX_STDIN_BYTES, AbortSignal.abort(new Error('late'))),
    ).rejects.toThrow('late')
    expect(input.listenerCount('data')).toBe(0)
  })
})

describe('readPipedInput', () => {
  test('stops at the first line ending', async () => {
    const input = new PassThrough()
    const read = readPipedInput(input, MAX_STDIN_BYTES)
    input.write(`${SECRET}\nmore`)
    expect(await read).toBe(`${SECRET}\nmore`)
  })

  test('reads until the end when there is no line ending', async () => {
    const input = new PassThrough()
    const read = readPipedInput(input, MAX_STDIN_BYTES)
    input.write('abc')
    input.end('def')
    expect(await read).toBe('abcdef')
  })

  test('cuts at the byte limit', async () => {
    const input = new PassThrough()
    const read = readPipedInput(input, 8)
    input.write('x'.repeat(20))
    expect(await read).toBe('x'.repeat(8))
  })

  test('rejects on a stream error', async () => {
    const input = new PassThrough()
    const read = readPipedInput(input, MAX_STDIN_BYTES)
    input.emit('error', new Error('broken pipe'))
    await expect(read).rejects.toThrow('broken pipe')
  })
})

describe('printable', () => {
  test('replaces control, C1 and bidirectional-control characters; keeps other text', () => {
    expect(printable('ada\u202Emoc.evil@x')).toBe('ada?moc.evil@x')
    expect(printable('a\u001b[2Jb\u0085c\u2066d\u200fe\u061cf')).toBe('a?[2Jb?c?d?e?f')
    expect(printable('Zoë Ł 名前')).toBe('Zoë Ł 名前')
    // Invisible format characters: zero-width, soft hyphen, BOM, line separator, tag characters.
    expect(printable('a\u200bb\u00adc\ufeffd\u2028e\u{e0041}f')).toBe('a?b?c?d?e?f')
  })
})
