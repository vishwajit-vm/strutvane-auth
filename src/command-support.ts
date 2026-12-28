/**
 * What every command auth contributes shares: the CLI's command shape (auth never imports the
 * CLI, so the parts it uses are declared here), the mapping of expected failures to messages and
 * exit codes, and the password plumbing. Its own module so `commands.ts` (the command list) and
 * each command module (`recover-command.ts`) use one copy without importing each other.
 *
 * Exit codes follow the CLI: 0 success, 2 usage, 3 validation, 4 conflict, 5 database, 130 a
 * prompt cancelled with Ctrl+C.
 *
 * @module
 */
import { IdentityAdminError } from './admin-error.ts'
import { passwordMessage } from './command-messages.ts'
import { PromptAborted, type PromptTerminal } from './hidden-prompt.ts'
import { IdentitySetupError } from './identity/identity-setup-error.ts'
import { askNewPassword, type PasswordRefusal, type PasswordSource } from './password-source.ts'

/** The parts of the CLI's command context these commands use. */
export interface AuthCommandContext {
  readonly flags: Readonly<Record<string, string | boolean | string[] | undefined>>
  /** Positional arguments, for commands that declare `args`. */
  readonly args?: Readonly<Record<string, string | string[] | undefined>>
  /** `interactive` is `false` with `--no-interactive`: never prompt then. */
  readonly globals?: { readonly interactive?: boolean }
  requireProject(): { readonly root: string }
  /**
   * The CLI's prompter, for questions in a terminal (`auth:recover`'s guided mode). Absent from
   * older CLIs; `interactive` is `false` when no person can answer (no terminal, `--no-interactive`).
   */
  readonly prompt?: AuthPrompter
  readonly out: {
    line(text?: string): void
    success(text: string): void
    info(text: string): void
    warn(text: string): void
    /** Text on stdout exactly as given, also with `--quiet` (human mode only). */
    raw?(text: string): void
    /** `true` with `--json`: only the returned `data` is printed. */
    readonly json?: boolean
  }
}

/** The part of the CLI's prompter auth uses (visible questions only; secrets use hidden-prompt.ts). */
export interface AuthPrompter {
  readonly interactive: boolean
  confirm(message: string, options?: { readonly default?: boolean }): Promise<boolean>
  text(message: string, options?: { readonly default?: string }): Promise<string>
  select(
    message: string,
    choices: readonly { readonly value: string; readonly label: string }[],
    options?: { readonly default?: string },
  ): Promise<string>
}

/** A contributed command, in the CLI's shape. */
export interface AuthCommand {
  readonly name: string
  readonly description: string
  readonly details?: string
  readonly args?: Readonly<
    Record<string, { readonly description?: string; readonly required?: boolean }>
  >
  readonly flags?: Readonly<
    Record<
      string,
      {
        readonly type: 'boolean' | 'string'
        readonly description?: string
        /** A string flag that may be given more than once (the CLI hands over a list). */
        readonly multiple?: boolean
      }
    >
  >
  readonly examples?: readonly string[]
  /** Left out of `node strut list` (still runnable, still in `node strut help <name>`). */
  readonly hidden?: boolean
  run(
    ctx: AuthCommandContext,
  ): Promise<{ readonly exitCode?: number; readonly data?: unknown } | undefined>
}

/** A string flag or argument, trimmed; `undefined` when absent or empty. */
export const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined

/** The real terminal, looked up only when a prompt is needed (never at import). */
export const processTerminal = (): PromptTerminal => ({
  input: process.stdin,
  output: process.stderr,
})

/** Turn an expected failure into a message and an exit code. */
export async function guarded(
  ctx: AuthCommandContext,
  run: () => Promise<{ readonly exitCode?: number; readonly data?: unknown } | undefined>,
): Promise<{ readonly exitCode?: number; readonly data?: unknown } | undefined> {
  try {
    return await run()
  } catch (error) {
    if (error instanceof IdentityAdminError) {
      ctx.out.warn(error.message)
      return { exitCode: error.code === 'email_unavailable' ? 4 : 3 }
    }
    if (error instanceof IdentitySetupError) {
      ctx.out.warn(error.message)
      return { exitCode: 3 }
    }
    if (error instanceof PromptAborted) {
      ctx.out.warn(passwordMessage('prompt_aborted'))
      return { exitCode: 130 }
    }
    const code = (error as { code?: unknown }).code
    if (typeof code === 'string' && /^(?:ECONNREFUSED|ENOTFOUND|28P01|3D000|57P03)$/.test(code)) {
      ctx.out.warn(
        `Cannot reach the database (${code}). Check DB_* in .env and that it is running.`,
      )
      return { exitCode: 5 }
    }
    throw error
  }
}

/**
 * A command whose expected failures (database down, prompt cancelled) become exit codes: its whole
 * `run` goes through {@link guarded}.
 *
 * @example
 * const kit = guardedCommand(createKitCommand())
 */
export function guardedCommand(command: AuthCommand): AuthCommand {
  return { ...command, run: (ctx) => guarded(ctx, () => command.run(ctx)) }
}

/** Print a usage message and return exit code 2. */
export const usage = (ctx: AuthCommandContext, message: string) => {
  ctx.out.warn(message)
  return { exitCode: 2 }
}

/** Print a password-source refusal (a catalog key) and return its exit code. */
export const refuse = (
  ctx: AuthCommandContext,
  refusal: PasswordRefusal,
  exitCode: number,
): { readonly exitCode: number } => {
  ctx.out.warn(passwordMessage(refusal.refused, refusal.values))
  return { exitCode }
}

/**
 * The new password from a decided source: as given, or asked twice on the terminal. A refusal
 * (empty, the two entries differ) is returned for the caller to print; nothing has changed then.
 */
export async function newPassword(
  source: Exclude<PasswordSource, { readonly kind: 'refused' }>,
  question: string,
): Promise<string | PasswordRefusal> {
  if (source.kind === 'given') return source.password
  const asked = await askNewPassword(source.io, question, passwordMessage('prompt_repeat'))
  return 'refused' in asked ? asked : asked.password
}

/** Whether this process runs as root (`process.getuid() === 0`; never on Windows). */
export const runningAsRoot = (): boolean => process.getuid?.() === 0

/**
 * The `--allow-root` flag, defined once for every command that refuses root
 * ({@link refuseRoot}).
 */
export const ALLOW_ROOT_FLAG: {
  readonly 'allow-root': { readonly type: 'boolean'; readonly description: string }
} = Object.freeze({
  'allow-root': Object.freeze({
    type: 'boolean',
    description: 'Run even as root (only when the app itself runs as root)',
  }),
})

/**
 * Refuse to run as root, for every command that opens the app's database through the admin API
 * (`auth:user:create`, `auth:user:password`, `auth:token:create`, `auth:token:list`,
 * `auth:token:revoke`, `tenant:create`, `tenant:member:add`, `auth:recover`, `auth:kit`). One check, so the
 * commands can't drift apart.
 *
 * Why: run as root, the files such a command creates (SQLite journal and WAL files next to the
 * database, the app's log files in `storage/logs`) belong to root, and the app, running as its
 * own user, can no longer write them: the next sign-in fails. (`install:auth` and
 * `auth:migration` only write project source files, as a developer does, and keep no check.) With `--allow-root` (an app that itself runs
 * as root) it goes on with a warning. Call it first, before anything is read or opened.
 *
 * @returns the outcome to return (exit 3) when refused; `undefined` to go on.
 * @example
 * ```ts
 * const refused = refuseRoot(ctx, 'auth:user:password')
 * if (refused) return refused
 * ```
 */
export function refuseRoot(
  ctx: AuthCommandContext,
  command: string,
  isRoot: () => boolean = runningAsRoot,
): { readonly exitCode: number } | undefined {
  if (!isRoot()) return undefined
  if (ctx.flags['allow-root'] !== true) {
    ctx.out.warn(passwordMessage('root_refused', { command }))
    return { exitCode: 3 }
  }
  ctx.out.warn(passwordMessage('root_allowed'))
  return undefined
}
