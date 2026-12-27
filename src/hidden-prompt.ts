/**
 * A terminal prompt that reads a secret without echoing it (`node strut auth:user:password`).
 *
 * Why its own: the CLI's prompter has no hidden input, and a password typed at a visible prompt
 * ends up in terminal scrollback and screen recordings. Auth adds no prompt library for one
 * question (supply chain, ECOSYSTEM §6), so this reads the terminal in raw mode itself:
 *
 * - nothing is echoed (not even `*`: the length of a password is a hint too);
 * - Enter (`\r` on Windows, `\n` elsewhere) finishes; Backspace removes the last character;
 * - Ctrl+C, Ctrl+D or the input closing cancel with {@link PromptAborted} (nothing is changed);
 * - an escape sequence (arrow keys, function keys) is skipped, other control characters ignored;
 * - the terminal's previous raw mode is ALWAYS restored and the listeners removed, also when the
 *   prompt is cancelled, so the shell is never left without echo.
 *
 * It is only used when the input is a terminal (`isTTY` and `setRawMode`); callers check
 * {@link canPromptHidden} first and otherwise ask for `--password-env`.
 *
 * @module
 */

/** The part of `process.stdin` the prompt uses (a fake one in tests). */
export interface PromptInput {
  readonly isTTY?: boolean | undefined
  readonly isRaw?: boolean | undefined
  setRawMode?(mode: boolean): unknown
  on(event: 'data' | 'end' | 'error', listener: (chunk?: unknown) => void): unknown
  off(event: 'data' | 'end' | 'error', listener: (chunk?: unknown) => void): unknown
  resume(): unknown
  pause(): unknown
}

/** Where the question goes (`process.stderr`, so `--json` output on stdout stays clean). */
export interface PromptOutput {
  write(text: string): unknown
}

/** The terminal a hidden prompt runs on. */
export interface PromptTerminal {
  readonly input: PromptInput
  readonly output: PromptOutput
}

/** The person cancelled the prompt (Ctrl+C / Ctrl+D) or the input closed. */
export class PromptAborted extends Error {
  override readonly name = 'PromptAborted'
  constructor() {
    super('The prompt was cancelled')
  }
}

/** True when `input` is a terminal this module can read without echo. */
export function canPromptHidden(input: PromptInput): boolean {
  return input.isTTY === true && typeof input.setRawMode === 'function'
}

const ENTER = new Set(['\r', '\n'])
const ABORT = new Set(['\u0003', '\u0004'])
const BACKSPACE = new Set(['\u007f', '\b'])

/**
 * Ask `question` on `terminal` and resolve what was typed, without echoing it.
 *
 * @throws {PromptAborted} on Ctrl+C, Ctrl+D or when the input ends.
 * @throws {TypeError} when the input is not a terminal (check {@link canPromptHidden} first).
 * @example
 * ```ts
 * const password = await readHidden('New password: ', { input: process.stdin, output: process.stderr })
 * ```
 */
export function readHidden(question: string, terminal: PromptTerminal): Promise<string> {
  return readTerminal(question, terminal, false)
}

/**
 * Ask `question` on `terminal` and resolve what was typed, echoing it: for confirmations that are
 * not secret (`node strut auth:kit` asks for the kit name before a downgrade). Same keys, same
 * cancellation and the same terminal restore as {@link readHidden}.
 *
 * @throws {PromptAborted} on Ctrl+C, Ctrl+D or when the input ends.
 * @example
 * ```ts
 * const answer = await readVisible('Type "basic" to confirm: ', { input: process.stdin, output: process.stderr })
 * ```
 */
export function readVisible(question: string, terminal: PromptTerminal): Promise<string> {
  return readTerminal(question, terminal, true)
}

/** The shared raw-mode reader behind {@link readHidden} and {@link readVisible}. */
function readTerminal(question: string, terminal: PromptTerminal, echo: boolean): Promise<string> {
  const { input, output } = terminal
  if (!canPromptHidden(input) || !input.setRawMode)
    return Promise.reject(new TypeError('readHidden needs a terminal (TTY) input'))
  const setRawMode = input.setRawMode.bind(input)
  const wasRaw = input.isRaw === true
  return new Promise<string>((resolve, reject) => {
    const chars: string[] = []
    let done = false
    const finish = (outcome: { value: string } | { error: Error }) => {
      if (done) return
      done = true
      input.off('data', onData)
      input.off('end', onEnd)
      input.off('error', onError)
      try {
        setRawMode(wasRaw)
      } finally {
        input.pause()
        output.write('\n')
        if ('value' in outcome) resolve(outcome.value)
        else reject(outcome.error)
      }
    }
    const onData = (chunk?: unknown) => {
      const text =
        typeof chunk === 'string' ? chunk : Buffer.isBuffer(chunk) ? chunk.toString('utf8') : ''
      for (const char of text) {
        if (ENTER.has(char)) return finish({ value: chars.join('') })
        if (ABORT.has(char)) return finish({ error: new PromptAborted() })
        if (BACKSPACE.has(char)) {
          if (chars.pop() !== undefined && echo) output.write('\b \b')
        }
        // An escape sequence arrives in one chunk: skip the rest of it.
        else if (char === '\u001b') return
        else if (char >= ' ') {
          chars.push(char)
          if (echo) output.write(char)
        }
      }
    }
    const onEnd = () => finish({ error: new PromptAborted() })
    const onError = () => finish({ error: new PromptAborted() })
    output.write(question)
    input.on('data', onData)
    input.on('end', onEnd)
    input.on('error', onError)
    try {
      setRawMode(true)
      input.resume()
    } catch (error) {
      finish({ error: error instanceof Error ? error : new PromptAborted() })
    }
  })
}
