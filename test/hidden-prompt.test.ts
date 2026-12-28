/**
 * The hidden terminal prompt behind `node strut auth:user:password`: nothing echoed, Enter on
 * every platform, Backspace, escape sequences skipped, Ctrl+C / Ctrl+D / a closed input cancel,
 * and the terminal ALWAYS restored (raw mode back, listeners gone), whatever happened.
 */
import { EventEmitter } from 'node:events'
import { describe, expect, test } from 'vitest'
import { canPromptHidden, PromptAborted, readHidden, readVisible } from '../src/hidden-prompt.ts'

class FakeTty extends EventEmitter {
  isTTY: boolean | undefined = true
  isRaw = false
  readonly rawModes: boolean[] = []
  readonly written: string[] = []
  paused = true
  failRawMode = false
  readonly output = { write: (text: string) => void this.written.push(text) }
  setRawMode(mode: boolean): this {
    if (this.failRawMode) throw new Error('not a real terminal')
    this.isRaw = mode
    this.rawModes.push(mode)
    return this
  }
  resume(): this {
    this.paused = false
    return this
  }
  pause(): this {
    this.paused = true
    return this
  }
  /** Each argument is one chunk, as the terminal delivers it. */
  type(...chunks: (string | Buffer)[]): void {
    for (const chunk of chunks) this.emit('data', chunk)
  }
  get terminal() {
    return { input: this, output: this.output }
  }
}

const settled = (tty: FakeTty) => {
  expect(tty.listenerCount('data')).toBe(0)
  expect(tty.listenerCount('end')).toBe(0)
  expect(tty.listenerCount('error')).toBe(0)
  expect(tty.paused).toBe(true)
}

describe('readHidden', () => {
  test('reads a line without echoing it, then restores the terminal', async () => {
    const tty = new FakeTty()
    const answer = readHidden('Password: ', tty.terminal)
    tty.type(Buffer.from('s3cret phrase', 'utf8'), '\r')
    expect(await answer).toBe('s3cret phrase')
    expect(tty.written).toEqual(['Password: ', '\n'])
    expect(tty.rawModes).toEqual([true, false])
    settled(tty)
  })

  test('Backspace edits, escape sequences and control characters are ignored, \\n ends too', async () => {
    const tty = new FakeTty()
    const answer = readHidden('? ', tty.terminal)
    tty.type('ab\u007fc', '\u001b[A', '\t\bd', 'é😀\n')
    expect(await answer).toBe('adé😀')
  })

  test('text after Enter in the same chunk is not part of the answer', async () => {
    const tty = new FakeTty()
    const answer = readHidden('? ', tty.terminal)
    tty.type('first\rsecond')
    expect(await answer).toBe('first')
  })

  test.each([
    ['Ctrl+C', '\u0003'],
    ['Ctrl+D', '\u0004'],
  ])('%s cancels with PromptAborted and restores the terminal', async (_name, key) => {
    const tty = new FakeTty()
    const answer = readHidden('? ', tty.terminal)
    tty.type(`half typed${key}`)
    await expect(answer).rejects.toBeInstanceOf(PromptAborted)
    expect(tty.isRaw).toBe(false)
    settled(tty)
  })

  test('the input closing or failing cancels', async () => {
    for (const event of ['end', 'error'] as const) {
      const tty = new FakeTty()
      const answer = readHidden('? ', tty.terminal)
      tty.emit(event, new Error('gone'))
      await expect(answer).rejects.toBeInstanceOf(PromptAborted)
      settled(tty)
    }
  })

  test('a terminal that was already raw is left raw', async () => {
    const tty = new FakeTty()
    tty.isRaw = true
    const answer = readHidden('? ', tty.terminal)
    tty.type('x\r')
    await answer
    expect(tty.rawModes).toEqual([true, true])
  })

  test('refuses an input that is not a terminal, and cleans up when raw mode fails', async () => {
    const pipe = new FakeTty()
    pipe.isTTY = undefined
    expect(canPromptHidden(pipe)).toBe(false)
    await expect(readHidden('? ', pipe.terminal)).rejects.toBeInstanceOf(TypeError)
    expect(pipe.written).toEqual([])

    const broken = new FakeTty()
    broken.failRawMode = true
    expect(canPromptHidden(broken)).toBe(true)
    await expect(readHidden('? ', broken.terminal)).rejects.toThrow(/not a real terminal/)
    expect(broken.listenerCount('data')).toBe(0)
  })
})

describe('readVisible (auth:kit confirmations)', () => {
  test('echoes what is typed, Backspace erases on screen, the terminal is restored', async () => {
    const tty = new FakeTty()
    const answer = readVisible('Type "basic" to confirm: ', tty.terminal)
    tty.type('basx', '\x7f', 'ic', '\r')
    expect(await answer).toBe('basic')
    expect(tty.written).toEqual([
      'Type "basic" to confirm: ',
      'b',
      'a',
      's',
      'x',
      '\b \b',
      'i',
      'c',
      '\n',
    ])
    expect(tty.rawModes).toEqual([true, false])
    settled(tty)
  })

  test('Ctrl+C cancels like the hidden prompt', async () => {
    const tty = new FakeTty()
    const answer = readVisible('? ', tty.terminal)
    tty.type('\x03')
    await expect(answer).rejects.toBeInstanceOf(PromptAborted)
    settled(tty)
  })
})
