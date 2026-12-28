/**
 * Where a command gets a NEW password from: one place for `auth:user:create`,
 * `auth:user:password` and `auth:recover`, so the rules can't drift apart between them.
 *
 * The rules, and why:
 * - **Never a flag.** A password in argv is visible in process listings and shell history.
 * - `--password-env <NAME>` names an environment variable that holds it (scripts, CI). With
 *   `forgetEnv` the variable is deleted from this process once read, so nothing started later
 *   (a child process, a crash report) inherits it. With `projectRoot`, a NAME that one of the
 *   project's `.env` files also defines is refused (`env_in_file`) before the value is used: the
 *   CLI loads those files into the environment, so the password could be coming from a file next
 *   to the app instead of from this run (env-file-names.ts).
 * - `--password-stdin` reads one line from piped input (`< secret.txt`, a secret manager's CLI).
 *   It refuses a terminal: a terminal in its normal mode would echo what is typed. It waits at
 *   most {@link STDIN_TIMEOUT_MS}: a pipe whose writer never writes or closes (a secret manager
 *   waiting for a login) must not leave a recovery command hanging with the database open.
 * - Otherwise, in a terminal, a hidden prompt asked twice ({@link askNewPassword}).
 * - With no terminal and no source, the caller gets `source_missing` and changes nothing: never a
 *   visible prompt, never a guess.
 *
 * Every refusal is a catalog key ({@link PasswordCommandMessage}) with the values to fill in, so
 * the caller prints it with its own exit code. No refusal ever contains the password.
 *
 * @module
 */
import type { PasswordCommandMessage } from './command-messages.ts'
import { envFilesDefining } from './env-file-names.ts'
import { canPromptHidden, type PromptTerminal, readHidden } from './hidden-prompt.ts'
import { printable } from './printable.ts'

/** The longest piped input read for `--password-stdin` (far above any password rule's maximum). */
export const MAX_STDIN_BYTES = 4096

/** How long `--password-stdin` waits for the first line before refusing (`stdin_timeout`). */
export const STDIN_TIMEOUT_MS = 30_000

/** A refusal: a catalog key and the values it needs. */
export interface PasswordRefusal {
  readonly refused: PasswordCommandMessage
  readonly values?: Readonly<Record<string, string | number>>
}

/** What {@link passwordSource} decided. */
export type PasswordSource =
  | { readonly kind: 'given'; readonly password: string }
  | { readonly kind: 'prompt'; readonly io: PromptTerminal }
  | ({ readonly kind: 'refused' } & PasswordRefusal)

/** Options for {@link passwordSource}. */
export interface PasswordSourceOptions {
  /** `--password-env`: the NAME of the environment variable holding the password. */
  readonly envName?: string | undefined
  /** `--password-stdin`: read one line from piped input. */
  readonly stdin?: boolean
  /** `false` with `--no-interactive`: never prompt. */
  readonly interactive?: boolean
  /** The terminal, looked up only when a prompt is needed. */
  readonly terminal: () => PromptTerminal
  /**
   * Reads piped input up to `max` bytes (default: the process's stdin; a fake one in tests),
   * and stops when `signal` aborts (the timeout).
   */
  readonly readStdin?: (max: number, signal: AbortSignal) => Promise<string>
  /** How long to wait for piped input (default {@link STDIN_TIMEOUT_MS}). */
  readonly stdinTimeoutMs?: number
  /** Delete the `--password-env` variable from `process.env` once read. */
  readonly forgetEnv?: boolean
  /**
   * The project root, looked up only with `envName`: a NAME that a `.env` file there defines is
   * refused (`env_in_file`). Every command passes it; leaving it out skips the check.
   */
  readonly projectRoot?: () => string
}

/**
 * Decide where the new password comes from, BEFORE anything is opened or looked up, so a missing
 * source fails at once.
 *
 * @example
 * ```ts
 * const source = await passwordSource({ envName: 'NEW_PASSWORD', terminal: () => ({ input: process.stdin, output: process.stderr }) })
 * if (source.kind === 'refused') return usage(passwordMessage(source.refused, source.values))
 * ```
 */
export async function passwordSource(options: PasswordSourceOptions): Promise<PasswordSource> {
  if (options.envName !== undefined && options.stdin === true)
    return { kind: 'refused', refused: 'source_twice' }
  if (options.envName !== undefined) {
    const password = process.env[options.envName]
    if (options.forgetEnv === true) delete process.env[options.envName]
    const files = options.projectRoot
      ? envFilesDefining(options.projectRoot(), options.envName)
      : []
    if (files.length > 0)
      return {
        kind: 'refused',
        refused: 'env_in_file',
        // File names come from the directory listing: shown through the terminal sanitiser.
        values: { name: printable(options.envName), files: files.map(printable).join(', ') },
      }
    if (!password)
      return { kind: 'refused', refused: 'env_empty', values: { name: options.envName } }
    return { kind: 'given', password }
  }
  if (options.stdin === true) {
    if (options.terminal().input.isTTY === true) return { kind: 'refused', refused: 'stdin_tty' }
    const timeoutMs = options.stdinTimeoutMs ?? STDIN_TIMEOUT_MS
    const signal = AbortSignal.timeout(timeoutMs)
    let text: string
    try {
      text = await untilAborted(
        (options.readStdin ?? readProcessStdin)(MAX_STDIN_BYTES, signal),
        signal,
      )
    } catch {
      if (signal.aborted)
        return {
          kind: 'refused',
          refused: 'stdin_timeout',
          values: { seconds: Math.ceil(timeoutMs / 1000) },
        }
      return { kind: 'refused', refused: 'stdin_unreadable' }
    }
    // A full buffer with no line end: the password was cut. Setting a cut password would lock
    // out the very account being recovered, so refuse instead.
    if (Buffer.byteLength(text) >= MAX_STDIN_BYTES && !/[\r\n]/.test(text))
      return { kind: 'refused', refused: 'stdin_truncated' }
    // The first line, without a UTF-8 byte order mark or its line ending; nothing after it is
    // read as part of the password.
    const password = /^([^\r\n]*)/.exec(text.replace(/^\uFEFF/, ''))?.[1] ?? ''
    if (password === '') return { kind: 'refused', refused: 'stdin_empty' }
    // NULs (a UTF-16 file), other controls or U+FFFD (bytes that were not UTF-8): not what the
    // operator typed, so not a password anyone knows.
    if (/[\p{Cc}\uFFFD]/u.test(password)) return { kind: 'refused', refused: 'stdin_unreadable' }
    return { kind: 'given', password }
  }
  const io = options.terminal()
  if (options.interactive === false || !canPromptHidden(io.input))
    return { kind: 'refused', refused: 'source_missing' }
  return { kind: 'prompt', io }
}

/** `work`, or a rejection once `signal` aborts, whichever comes first (a reader may ignore it). */
function untilAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason)
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      (value) => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(error)
      },
    )
  })
}

/**
 * Ask for a new password twice on a terminal, without echo. Resolves the password, or a refusal
 * (`prompt_empty`, `prompt_mismatch`) after which nothing must change.
 *
 * @throws {PromptAborted} on Ctrl+C / Ctrl+D (the caller exits 130).
 * @example
 * ```ts
 * const asked = await askNewPassword(io, 'New password for ada@acme.test: ', 'Repeat the password: ')
 * if ('refused' in asked) return refuse(asked)
 * ```
 */
export async function askNewPassword(
  io: PromptTerminal,
  question: string,
  repeat: string,
): Promise<{ readonly password: string } | PasswordRefusal> {
  const first = await readHidden(question, io)
  if (first === '') return { refused: 'prompt_empty' }
  const again = await readHidden(repeat, io)
  if (again !== first) return { refused: 'prompt_mismatch' }
  return { password: first }
}

/** The part of a readable stream {@link readPipedInput} uses (`process.stdin`, or a fake one). */
export interface PipedInput {
  on(event: 'data', listener: (chunk: Buffer | string) => void): unknown
  on(event: 'end', listener: () => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  off(event: 'data', listener: (chunk: Buffer | string) => void): unknown
  off(event: 'end', listener: () => void): unknown
  off(event: 'error', listener: (error: Error) => void): unknown
  resume(): unknown
  pause(): unknown
}

/**
 * Read piped input until the first line ends, the input ends, or `max` bytes arrived (more is
 * cut: only the first line is used), or `signal` aborts (rejects with its reason). The stream is
 * paused afterwards so the process can exit.
 *
 * @example
 * const text = await readPipedInput(process.stdin, MAX_STDIN_BYTES, AbortSignal.timeout(30_000))
 */
export function readPipedInput(
  input: PipedInput,
  max: number,
  signal?: AbortSignal,
): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    const onAbort = () => {
      detach()
      reject(signal?.reason)
    }
    const detach = () => {
      input.off('data', onData)
      input.off('end', onEnd)
      input.off('error', onError)
      signal?.removeEventListener('abort', onAbort)
      input.pause()
    }
    const onEnd = () => {
      detach()
      resolve(Buffer.concat(chunks).subarray(0, max).toString('utf8'))
    }
    const onData = (chunk: Buffer | string) => {
      const buffer = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
      chunks.push(buffer)
      size += buffer.length
      if (size >= max || buffer.includes(0x0a)) onEnd()
    }
    const onError = (error: Error) => {
      detach()
      reject(error)
    }
    if (signal?.aborted) return reject(signal.reason)
    signal?.addEventListener('abort', onAbort, { once: true })
    input.on('data', onData)
    input.on('end', onEnd)
    input.on('error', onError)
    input.resume()
  })
}

/** The process's own stdin, read only when `--password-stdin` asks for it. */
const readProcessStdin = (max: number, signal: AbortSignal): Promise<string> =>
  readPipedInput(process.stdin, max, signal)
