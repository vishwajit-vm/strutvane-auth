/**
 * CLI commands contributed by `@strutvane/auth` (package.json `strutvane.commands`), loaded by the
 * project-local CLI from the app's `node_modules`. Plain objects in the CLI's command shape; auth
 * never imports the CLI.
 *
 * - `install:auth`: installs auth into a v2 app (AUTH-2): registers the provider in
 *   `bootstrap/providers.ts`, copies the migrations and writes `config/auth.ts` when missing. Every
 *   step is idempotent; see install.ts.
 * - `auth:migration`: copies auth's migrations into `database/migrations` (native engine: the
 *   columns auth adds to the app's `users` table and auth's own tables, decision #2; files that are
 *   already there are left alone), applied by `node strut migrate`. The deprecated Better Auth
 *   adapter still gets `<timestamp>_auth_identity.sql` with only what is missing.
 * - `auth:user:create --email [--name] [--role R] [--verified] [--password-env VAR]`: an account
 *   that can sign in (the password is asked hidden in a terminal or read from an environment
 *   variable, so it never lands in shell history or process listings).
 * - `auth:user:password <email> [--password-env VAR]`: set an existing account's password (the
 *   first admin whose one-time password was never shown). Asked twice, hidden, in a terminal;
 *   from an environment variable otherwise; never a flag. Signs every device out.
 * - `auth:token:create <email> --name [--ability P]... [--expires-in-days N]`,
 *   `auth:token:list <email>`, `auth:token:revoke <email> <id>`: personal access tokens from the
 *   server (B-16). The new token is printed once and never logged.
 * - `auth:kit [api|headless|basic|full]`: shows the app's auth kit, or switches to another
 *   (RFC-0030; see kit-command.ts). `install:auth --kit <kit>` picks the kit for a new config.
 * - `tenant:create --name --slug --owner <email>` and
 *   `tenant:member:add --tenant <slug|id> --email --role`: team commands. `node strut list`
 *   shows them only in an app with teams on (B-08: `hidden` is a getter that reads the
 *   plain-data `config/tenancy.ts` synchronously, because the CLI reads it before any app config
 *   is loaded), and in an app with teams off they refuse to run (exit 3) and say how to turn
 *   teams on (N-17).
 *
 * Exit codes follow the CLI: 0 success, 2 usage, 3 validation, 4 conflict, 5 database, 130 a
 * prompt cancelled with Ctrl+C.
 *
 * @module
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import {
  IdentityAdminError,
  IdentitySetupError,
  loadAuthProject,
  openIdentityAdmin,
} from './admin.ts'
import { passwordMessage } from './command-messages.ts'
import { canPromptHidden, PromptAborted, type PromptTerminal, readHidden } from './hidden-prompt.ts'
import { createAppIdentity, RATE_LIMIT_TABLE } from './identity/app-identity.ts'
import { engineConfigFrom, resolveFeatures } from './identity/engine-config.ts'
import { ensureAuthConfig, PROVIDERS_FILE, registerAuthProvider } from './install.ts'
import { createKitCommand } from './kit-command.ts'
import { kitMessage } from './kit-messages.ts'
import { AUTH_KIT_NAMES, DEFAULT_AUTH_KIT, isAuthKitName } from './kits.ts'
import { copyAuthMigrations } from './migrations.ts'
import { rateLimitTableSql } from './postgres/rate-limit-store.ts'
import { tenancyEnabledInSource, tenancyOn, tenancySettings } from './tenancy-settings.ts'

/** The parts of the CLI's command context these commands use. */
export interface AuthCommandContext {
  readonly flags: Readonly<Record<string, string | boolean | string[] | undefined>>
  /** Positional arguments, for commands that declare `args`. */
  readonly args?: Readonly<Record<string, string | string[] | undefined>>
  /** `interactive` is `false` with `--no-interactive`: never prompt then. */
  readonly globals?: { readonly interactive?: boolean }
  requireProject(): { readonly root: string }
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

const BREAKPOINT = '--> statement-breakpoint'

/** A repeatable string flag as a list (one value, several, or none), trimmed, empty ones dropped. */
const list = (v: unknown): string[] =>
  (Array.isArray(v) ? v : [v])
    .filter((x): x is string => typeof x === 'string')
    .map((x) => x.trim())
    .filter((x) => x !== '')

const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined

/** `20261114083000` for a Date (UTC), the framework's migration name prefix. */
export function migrationStamp(date: Date): string {
  return date.toISOString().replace(/[-:T]/g, '').slice(0, 14)
}

/** Split Better Auth's compiled SQL into statements joined by the framework's breakpoint. */
export function toMigrationFile(
  sql: string,
  created: Date,
  dialect: 'postgres' | 'sqlite' = 'postgres',
): string | undefined {
  const statements = sql
    .split(/;\s*(?:\r?\n|$)/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    // Idempotent, like the package migration: either file may run first on a fresh database.
    .map((s) =>
      s
        .replace(/^create table "/i, 'create table if not exists "')
        .replace(
          /^create (unique )?index "/i,
          (_m, unique: string | undefined) => `create ${unique ?? ''}index if not exists "`,
        ),
    )
  if (statements.length === 0) return undefined
  return [
    '-- strutvane:migration',
    '-- name: auth_identity',
    `-- dialect: ${dialect}`,
    `-- created: ${created.toISOString()}`,
    '-- Tables of the persistent identity (@strutvane/auth). Written by auth:migration.',
    statements.join(`;\n${BREAKPOINT}\n`) + ';',
    '',
  ].join('\n')
}

/** Turn an expected failure into a message and an exit code. */
async function guarded(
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

/** A command whose expected failures (database down, prompt cancelled) become exit codes. */
export function guardedCommand(command: AuthCommand): AuthCommand {
  return { ...command, run: (ctx) => guarded(ctx, () => command.run(ctx)) }
}

const usage = (ctx: AuthCommandContext, message: string) => {
  ctx.out.warn(message)
  return { exitCode: 2 }
}

/**
 * The native engine: copy the shipped migrations (idempotent, no database needed). The app owns
 * them from then on; `node strut migrate` applies them on any engine.
 */
function copyNativeMigrations(
  ctx: AuthCommandContext,
  root: string,
  dir: string,
): { readonly data: unknown } {
  const { copied, present } = copyAuthMigrations(dir)
  const rel = (file: string) => relative(root, join(dir, file)).replaceAll('\\', '/')
  for (const file of copied) ctx.out.success(`Created ${rel(file)}`)
  if (copied.length === 0)
    ctx.out.success('The auth migrations are already in database/migrations.')
  else ctx.out.info('Run: node strut migrate')
  return { data: { copied: copied.map(rel), present: present.map(rel) } }
}

const migrationCommand: AuthCommand = {
  name: 'auth:migration',
  description: 'Copy the auth migrations into database/migrations (then run node strut migrate)',
  details:
    'Copies the migrations persistent sign-in needs: the columns auth adds to your users table, and the tables for roles, sessions, tokens, passkeys, teams and rate limits. Files already in database/migrations are left as they are. Works on MySQL, MariaDB, PostgreSQL and SQLite.',
  async run(ctx) {
    return guarded(ctx, async () => {
      const project = await loadAuthProject(ctx.requireProject().root)
      if (project.auth.identity !== 'better-auth')
        return copyNativeMigrations(ctx, project.root, project.migrationsDirectory)
      if (project.auth.session?.driver === 'memory' || !project.database)
        throw new IdentitySetupError(
          'config/auth.ts: the identity is kept in memory (session.driver "memory" or no config/database.ts); it needs no tables.',
        )
      const identity = await createAppIdentity({
        auth: project.auth,
        appUrl: project.appUrl,
        root: project.root,
        engineConfig: engineConfigFrom(project.auth, { tenancy: true }),
        database: project.database,
        environment: project.environment,
        logger: { warn: (m: string) => ctx.out.warn(m), error: () => undefined },
        deliverPasswordReset: async () => undefined,
        verifyTables: false,
      })
      try {
        if (identity.driver !== 'database' || !identity.compileMigrations)
          throw new IdentitySetupError(
            'The deprecated Better Auth adapter needs PostgreSQL (config/database.ts).',
          )
        const dir = project.migrationsDirectory
        const written = existsSync(dir)
          ? readdirSync(dir).filter((f) => /_auth_identity\.sql$/.test(f))
          : []
        const missing = (await identity.tablesMissing?.()) ?? true
        // Written but not applied yet: a second file would create the same tables twice.
        if (written.length > 0 && missing) {
          ctx.out.info(`${written.at(-1)} is already written. Run: node strut migrate`)
          return { data: { written: null } }
        }
        // Better Auth answers ";" when nothing is missing.
        const sql = (await identity.compileMigrations()).replace(/^[\s;]+|[\s;]+$/g, '')
        // The adapter compiles only what is missing: nothing to write once the tables exist.
        if (!missing && sql === '') {
          ctx.out.success('The auth tables are up to date.')
          return { data: { written: null } }
        }
        const now = new Date()
        // The rate-limit table is ours, not Better Auth's; IF NOT EXISTS keeps it idempotent.
        const rateLimits = `${rateLimitTableSql({ table: RATE_LIMIT_TABLE })};`
        const file = toMigrationFile(
          sql === '' ? rateLimits : `${sql};\n${rateLimits}`,
          now,
          // The deprecated Better Auth adapter runs on PostgreSQL only (checked when it is created).
          identity.dialect === 'sqlite' ? 'sqlite' : 'postgres',
        )
        if (!file) return { data: { written: null } }
        mkdirSync(dir, { recursive: true })
        const path = join(dir, `${migrationStamp(now)}_auth_identity.sql`)
        writeFileSync(path, file, { flag: 'wx' })
        const rel = relative(project.root, path).replaceAll('\\', '/')
        ctx.out.success(`Created ${rel}. Run: node strut migrate`)
        return { data: { written: rel } }
      } finally {
        await identity.close()
      }
    })
  },
}

const installCommand: AuthCommand = {
  name: 'install:auth',
  description: 'Install sign-in into this app: register the provider, copy the migrations',
  details:
    'Adds @strutvane/auth/provider to bootstrap/providers.ts, copies the auth migrations into database/migrations and writes config/auth.ts if the app has none, with the switches of --kit (api, headless, basic or full; default full). Safe to run again: nothing that is already there is changed (switch kits later with node strut auth:kit). Then run: node strut migrate',
  flags: {
    kit: {
      type: 'string',
      description: `Auth kit for a new config/auth.ts: ${AUTH_KIT_NAMES.join(', ')} (default full)`,
    },
  },
  examples: ['node strut install:auth', 'node strut install:auth --kit api'],
  async run(ctx) {
    return guarded(ctx, async () => {
      const kit = ctx.flags['kit'] ?? DEFAULT_AUTH_KIT
      if (!isAuthKitName(kit))
        return usage(
          ctx,
          kitMessage('usage', { kit: String(kit), kits: AUTH_KIT_NAMES.join(', ') }),
        )
      const root = ctx.requireProject().root
      const config = ensureAuthConfig(root, kit)
      if (config) ctx.out.success(kitMessage('config_created_kit', { kit }))
      const provider = await registerAuthProvider(root, { warn: (m) => ctx.out.warn(m) })
      if (provider.status === 'added')
        ctx.out.success(`Registered the auth provider in ${PROVIDERS_FILE}`)
      else if (provider.status === 'unchanged')
        ctx.out.success(`The auth provider is already registered in ${PROVIDERS_FILE}`)
      else for (const line of provider.manual) ctx.out.line(`    ${line}`)
      const project = await loadAuthProject(root)
      const migrations =
        project.auth.identity === 'better-auth'
          ? undefined
          : copyNativeMigrations(ctx, project.root, project.migrationsDirectory)
      if (project.auth.identity === 'better-auth')
        ctx.out.info('Better Auth identity: run node strut auth:migration for its tables.')
      return {
        // A provider that still has to be added by hand is not a finished install (exit 3).
        ...(provider.status === 'manual' ? { exitCode: 3 } : {}),
        data: {
          config: config ? 'created' : 'present',
          provider: provider.status,
          manual: provider.manual,
          migrations: migrations?.data ?? null,
        },
      }
    })
  },
}

/** The real terminal, looked up only when a prompt is needed (never at import). */
const processTerminal = (): PromptTerminal => ({ input: process.stdin, output: process.stderr })

/** The name an account gets when `--name` is left out: the part of the email before the @. */
export function defaultNameFor(email: string): string {
  const local = email.slice(0, email.lastIndexOf('@')).trim()
  return local === '' ? email : local.slice(0, 200)
}

/**
 * `auth:user:create`: an account that can sign in when the operator says so (0.3 acceptance G-12,
 * F-26). Built by a factory, like {@link createUserPasswordCommand}, so tests can hand it a fake
 * terminal.
 *
 * - `--email` is the only required flag; `--name` defaults to the part before the @.
 * - `--role <role>` (repeatable) gives global roles from config/auth.ts; an unknown role is
 *   refused before anything is written.
 * - `--verified` marks the address as confirmed. Without it, an app with email verification on
 *   refuses the first sign-in until the mailed link is used (F-27): the command says so.
 * - The password comes from `--password-env <VAR>` or, in a terminal, a hidden prompt asked twice;
 *   never a flag, never printed. The sign-up rules apply (length, the common-password check).
 *
 * @example
 * ```ts
 * const command = createUserCreateCommand(() => ({ input: fakeStdin, output: fakeStderr }))
 * await command.run(ctx)
 * ```
 */
export function createUserCreateCommand(
  terminal: () => PromptTerminal = processTerminal,
): AuthCommand {
  return {
    name: 'auth:user:create',
    description:
      'Create an account (password asked in the terminal or read from an environment variable)',
    details:
      'Creates an account with the sign-up password rules. --role gives it a role from config/auth.ts (repeat it for several); --verified marks the email as confirmed, so email verification does not hold its first sign-in. The password is never a flag: in a terminal you are asked for it twice (nothing is shown); in scripts pass --password-env with the NAME of an environment variable that holds it. Exit codes: 2 usage, 3 refused (weak password, unknown role), 4 the email already has an account, 5 database unreachable, 130 cancelled.',
    flags: {
      email: { type: 'string', description: 'Email address' },
      name: { type: 'string', description: 'Display name (default: the part before the @)' },
      role: {
        type: 'string',
        multiple: true,
        description: 'A role from config/auth.ts, such as admin (repeat for several)',
      },
      verified: {
        type: 'boolean',
        description: 'Mark the email address as confirmed (only when you know it is theirs)',
      },
      'password-env': {
        type: 'string',
        description:
          'Name of the environment variable holding the password (never pass it as a flag)',
      },
    },
    examples: [
      'node strut auth:user:create --email ada@example.com --role admin --verified',
      'node strut auth:user:create --email ci@example.com --name "CI bot" --password-env CI_PASSWORD',
    ],
    async run(ctx) {
      const email = str(ctx.flags['email'])
      if (!email) return usage(ctx, passwordMessage('create_usage'))
      const name = str(ctx.flags['name']) ?? defaultNameFor(email)
      const roles = list(ctx.flags['role'])
      const verified = ctx.flags['verified'] === true
      const envName = str(ctx.flags['password-env'])
      let password: string | undefined
      if (envName !== undefined) {
        password = process.env[envName]
        if (!password) return usage(ctx, passwordMessage('env_empty', { name: envName }))
      }
      const io = password === undefined ? terminal() : undefined
      if (io && (ctx.globals?.interactive === false || !canPromptHidden(io.input)))
        return usage(ctx, passwordMessage('source_missing'))
      return guarded(ctx, async () => {
        const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
        try {
          // Before the prompt: never make someone type a password for an address that is taken.
          const existing = await idp.engine.findUserAsSystem({ email })
          if (existing.ok && existing.value)
            throw new IdentityAdminError(
              'email_unavailable',
              passwordMessage('create_taken', { email }),
            )
          let secret = password
          if (secret === undefined && io) {
            const first = await readHidden(passwordMessage('create_prompt_password', { email }), io)
            if (first === '') {
              ctx.out.warn(passwordMessage('prompt_empty'))
              return { exitCode: 3 }
            }
            const again = await readHidden(passwordMessage('prompt_repeat'), io)
            if (again !== first) {
              ctx.out.warn(passwordMessage('prompt_mismatch'))
              return { exitCode: 3 }
            }
            secret = first
          }
          if (secret === undefined) return usage(ctx, passwordMessage('source_missing'))
          const user = await idp.createUser({ email, name, password: secret, roles, verified })
          ctx.out.success(
            passwordMessage('create_done', {
              email: user.email,
              id: user.id,
              roles: user.roles.join(', ') || 'none',
            }),
          )
          if (user.emailVerification && !user.verified)
            ctx.out.warn(passwordMessage('create_unverified', { email: user.email }))
          // A teams app: say so when the new account is in no team (B-09), since it then sees no
          // team data at all. A personal team (teams.personal) counts.
          if (!user.inTeam && (await teamsEnabled(ctx.requireProject().root)))
            ctx.out.info(passwordMessage('create_no_team', { email: user.email }))
          if (user.roles.length === 0 && user.availableRoles.length > 0)
            ctx.out.info(
              passwordMessage('create_no_role', {
                email: user.email,
                roles: user.availableRoles.join(', '),
              }),
            )
          return {
            data: { id: user.id, email: user.email, roles: user.roles, verified: user.verified },
          }
        } finally {
          await idp.close()
        }
      })
    },
  }
}

/**
 * `auth:user:password`: set an existing account's password. Built by a factory so tests can hand
 * it a fake terminal; the exported command list uses the process's own.
 *
 * Order, and why: the password source is decided first (an empty `--password-env` or no terminal
 * fails at once, before the database is opened); the account is looked up BEFORE the prompt, so
 * nobody types a password twice for an address that has no account; the password is checked by
 * the engine's sign-up rules and set (see `SystemService.setPassword`); nothing secret is printed
 * or returned.
 *
 * @example
 * ```ts
 * const command = createUserPasswordCommand(() => ({ input: fakeStdin, output: fakeStderr }))
 * await command.run(ctx)
 * ```
 */
export function createUserPasswordCommand(
  terminal: () => PromptTerminal = processTerminal,
): AuthCommand {
  return {
    name: 'auth:user:password',
    description:
      'Set the password of an existing account (asked in the terminal, or from an environment variable)',
    details:
      'Sets the password of an account that already exists, for example the first admin whose one-time password was never shown. The password is never a flag: in a terminal you are asked for it twice (nothing is shown as you type); in scripts and CI pass --password-env with the NAME of an environment variable that holds it. It must pass the same rules as sign-up. Every session (remembered sign-ins too) and personal access token of the account is revoked, so other devices are signed out; passkeys and the authenticator app stay. Exit codes: 2 usage, 3 refused (unknown email, weak password, the two entries differ), 5 database unreachable, 130 cancelled.',
    args: {
      email: { description: 'Email address of the account (or --email)' },
    },
    flags: {
      email: {
        type: 'string',
        description: 'Email address of the account (instead of the argument)',
      },
      'password-env': {
        type: 'string',
        description:
          'Name of the environment variable holding the password (never pass the password itself as a flag)',
      },
    },
    examples: [
      'node strut auth:user:password admin@example.com',
      'node strut auth:user:password admin@example.com --password-env ADMIN_PASSWORD',
    ],
    async run(ctx) {
      const email = str(ctx.args?.['email']) ?? str(ctx.flags['email'])
      if (!email) return usage(ctx, passwordMessage('usage'))
      const envName = str(ctx.flags['password-env'])
      let password: string | undefined
      if (envName !== undefined) {
        password = process.env[envName]
        if (!password) return usage(ctx, passwordMessage('env_empty', { name: envName }))
      }
      const io = password === undefined ? terminal() : undefined
      if (io && (ctx.globals?.interactive === false || !canPromptHidden(io.input)))
        return usage(ctx, passwordMessage('source_missing'))
      return guarded(ctx, async () => {
        const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
        try {
          // Look the account up before asking: never make someone type a password for nothing.
          const found = await idp.engine.findUserAsSystem({ email })
          if (!found.ok || !found.value)
            throw new IdentityAdminError(
              'validation_failed',
              passwordMessage('not_found', { email }),
            )
          let secret = password
          if (secret === undefined && io) {
            const first = await readHidden(passwordMessage('prompt_password', { email }), io)
            if (first === '') {
              ctx.out.warn(passwordMessage('prompt_empty'))
              return { exitCode: 3 }
            }
            const again = await readHidden(passwordMessage('prompt_repeat'), io)
            if (again !== first) {
              ctx.out.warn(passwordMessage('prompt_mismatch'))
              return { exitCode: 3 }
            }
            secret = first
          }
          if (secret === undefined) return usage(ctx, passwordMessage('source_missing'))
          const result = await idp.setPassword({ email, password: secret })
          ctx.out.success(
            passwordMessage('done', {
              email: result.email,
              sessions: result.sessionsRevoked,
              tokens: result.tokensRevoked,
            }),
          )
          return {
            data: {
              id: result.userId,
              email: result.email,
              sessionsRevoked: result.sessionsRevoked,
              tokensRevoked: result.tokensRevoked,
            },
          }
        } finally {
          await idp.close()
        }
      })
    },
  }
}

/** What the team commands add to `node strut help <name>`. */
const TEAMS_ONLY_DETAILS =
  'Teams only: with teams off (features.teams in config/auth.ts and enabled in config/tenancy.ts) the command refuses to run, changes nothing, and says how to turn teams on. Listed by node strut list only in an app with teams on.'

/**
 * The project folder `node strut` runs in: the nearest folder (from the working directory up)
 * with a `config/` folder and a `package.json`. `undefined` outside a project.
 */
function projectFolder(from: string = process.cwd()): string | undefined {
  let dir = from
  for (;;) {
    if (existsSync(join(dir, 'config')) && existsSync(join(dir, 'package.json'))) return dir
    const parent = dirname(dir)
    if (parent === dir) return undefined
    dir = parent
  }
}

/**
 * Is tenancy on in the project `node strut` runs in, read SYNCHRONOUSLY from the plain-data
 * `config/tenancy.ts` (the file the installer writes and `node strut migrate` reads)? Used only to
 * decide whether `node strut list` shows the team commands (B-08): the CLI reads a command's
 * `hidden` flag synchronously, before any app config is loaded. The file is read as text, never
 * run ({@link tenancyEnabledInSource}); anything it cannot read counts as off (the commands stay
 * hidden, and still run and check teams properly when called by name).
 *
 * @example
 * tenancyListed('/srv/acme') // true when config/tenancy.ts says enabled: true
 */
export function tenancyListed(root: string | undefined = projectFolder()): boolean {
  if (root === undefined) return false
  const file = join(root, 'config', 'tenancy.ts')
  try {
    return existsSync(file) && tenancyEnabledInSource(readFileSync(file, 'utf8'))
  } catch {
    return false
  }
}

/**
 * Are teams on in the app at `root`? The engine's own rule (`resolveFeatures`): tenancy on in
 * `config/tenancy.ts` (by the framework's rule, the file the provider reads), or
 * `features.teams: true` in `config/auth.ts`. A config file that fails to load throws, and
 * {@link guarded} reports it (exit 3) instead of guessing.
 *
 * @example
 * await teamsEnabled('/srv/blog') // false for an app created without teams
 */
async function teamsEnabled(root: string): Promise<boolean> {
  const project = await loadAuthProject(root)
  const tenancy = tenancyOn(await tenancySettings(undefined, root))
  return resolveFeatures(project.auth, { tenancy }).teams
}

/**
 * Refuse a team command in an app with teams off (N-17): exit 3 with the way to turn them on,
 * before the flags are even read, so nobody fills in `--owner` for a command that cannot run.
 */
async function refuseWithoutTeams(
  ctx: AuthCommandContext,
  command: string,
): Promise<{ readonly exitCode: number } | undefined> {
  if (await teamsEnabled(ctx.requireProject().root)) return undefined
  ctx.out.warn(passwordMessage('teams_off', { command }))
  return { exitCode: 3 }
}

const tenantCreateCommand: AuthCommand = {
  name: 'tenant:create',
  description: 'Create a tenant (workspace) owned by an existing account (teams only)',
  details: TEAMS_ONLY_DETAILS,
  // Listed only where teams are on (B-08); read when `node strut list` asks.
  get hidden() {
    return !tenancyListed()
  },
  flags: {
    name: { type: 'string', description: 'Tenant name' },
    slug: { type: 'string', description: 'URL-safe unique id, e.g. acme' },
    owner: { type: 'string', description: 'Email of the owner (must have an account)' },
  },
  async run(ctx) {
    return guarded(ctx, async () => {
      const refused = await refuseWithoutTeams(ctx, 'tenant:create')
      if (refused) return refused
      const name = str(ctx.flags['name'])
      const slug = str(ctx.flags['slug'])
      const owner = str(ctx.flags['owner'])
      if (!name || !slug || !owner)
        return usage(
          ctx,
          'Usage: node strut tenant:create --name <name> --slug <slug> --owner <email>',
        )
      const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
      try {
        const tenant = await idp.ensureTenant({ name, slug, ownerEmail: owner })
        ctx.out.success(`Tenant ${tenant.slug} (${tenant.tenantId})`)
        return { data: tenant }
      } finally {
        await idp.close()
      }
    })
  },
}

const memberAddCommand: AuthCommand = {
  name: 'tenant:member:add',
  description: 'Give an account a role in a tenant (replaces its previous role there; teams only)',
  details: TEAMS_ONLY_DETAILS,
  // Listed only where teams are on (B-08); read when `node strut list` asks.
  get hidden() {
    return !tenancyListed()
  },
  flags: {
    tenant: { type: 'string', description: 'Tenant slug or id' },
    email: { type: 'string', description: 'Email of the account' },
    role: { type: 'string', description: 'A role from config/auth.ts, e.g. member or viewer' },
  },
  async run(ctx) {
    return guarded(ctx, async () => {
      const refused = await refuseWithoutTeams(ctx, 'tenant:member:add')
      if (refused) return refused
      const tenant = str(ctx.flags['tenant'])
      const email = str(ctx.flags['email'])
      const role = str(ctx.flags['role'])
      if (!tenant || !email || !role)
        return usage(
          ctx,
          'Usage: node strut tenant:member:add --tenant <slug> --email <email> --role <role>',
        )
      const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
      try {
        await idp.setMember({ tenant, email, role })
        ctx.out.success(`${email} is now ${role} in ${tenant}`)
        return { data: { tenant, email, role } }
      } finally {
        await idp.close()
      }
    })
  },
}

/**
 * A stored value made safe for a terminal: control characters and bidirectional overrides become
 * `?`. Token names are checked when created, but rows written before that check (or by another
 * client) are printed by `auth:token:list` too, and must never run as terminal escape sequences.
 */
const printable = (text: string): string =>
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the point is to replace them.
  text.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '?')

/** Epoch milliseconds as a UTC date and time, or `never`. */
const when = (at: number | null): string =>
  at === null ? 'never' : new Date(at).toISOString().replace('T', ' ').slice(0, 16)

/**
 * `auth:token:create <email>`: a personal access token for an existing account (B-16), what
 * Sanctum's `createToken` from tinker is in Laravel. The operator already runs code next to the
 * database, so no sign-in, password confirmation or rate limit; the settings route's rules apply
 * otherwise (name, abilities within `tokens.abilities`, expiry within `tokens.maxExpiryDays`).
 *
 * The token is shown ONCE: on stdout on its own line (also with `--quiet`), or as `plainText` in
 * the `--json` envelope. It is never written to a log, a file or an audit event (only its id is).
 *
 * @example
 * node strut auth:token:create ci@acme.test --name "Nightly export" --ability invoice.view
 */
const tokenCreateCommand: AuthCommand = {
  name: 'auth:token:create',
  description: 'Create an API token for an account (printed once)',
  details:
    'Creates a personal access token for an existing account, with the same rules as creating one in the app: --ability (repeatable) must be a pattern config/auth.ts tokens.abilities allows (default: all of them), --expires-in-days at most tokens.maxExpiryDays (default 365). The token is printed once, on its own line (with --json: data.plainText); store it in a secret manager. In an app with teams a token reaches team data only when it is bound to one team with --team <slug|id> (the account must be a member; the token then acts in that team only, while the account stays a member); without --team it reaches no team. Exit codes: 2 usage, 3 refused (unknown email, API tokens off, invalid value, not a member of --team), 5 database unreachable.',
  args: { email: { description: 'Email address of the account (or --email)' } },
  flags: {
    email: {
      type: 'string',
      description: 'Email address of the account (instead of the argument)',
    },
    name: { type: 'string', description: 'What the token is for, e.g. "Nightly export"' },
    ability: {
      type: 'string',
      multiple: true,
      description: 'An ability pattern such as invoice.view or invoice.* (repeat for several)',
    },
    'expires-in-days': { type: 'string', description: 'Lifetime in days (default 365)' },
    team: {
      type: 'string',
      description:
        "Bind the token to one of the account's teams (slug or id): it reaches that team's data only",
    },
  },
  examples: [
    'node strut auth:token:create ci@example.com --name "CI"',
    'node strut auth:token:create ci@example.com --name "Acme sync" --team acme',
    'node strut auth:token:create ci@example.com --name "Reports" --ability invoice.view --expires-in-days 30',
  ],
  async run(ctx) {
    const email = str(ctx.args?.['email']) ?? str(ctx.flags['email'])
    const name = str(ctx.flags['name'])
    if (!email || !name) return usage(ctx, passwordMessage('token_usage'))
    const days = str(ctx.flags['expires-in-days'])
    if (days !== undefined && !/^\d{1,6}$/.test(days))
      return usage(ctx, passwordMessage('token_usage'))
    const abilities = list(ctx.flags['ability'])
    const team = str(ctx.flags['team'])
    return guarded(ctx, async () => {
      // A bound token is only ever used through tenancy; refuse --team where the app's own rule
      // (config/tenancy.ts + features.teams) says teams are off, before anything is written.
      if (team !== undefined && !(await teamsEnabled(ctx.requireProject().root))) {
        ctx.out.warn(passwordMessage('token_team_teams_off'))
        return { exitCode: 3 }
      }
      const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
      try {
        const created = await idp.createToken({
          email,
          name,
          ...(abilities.length > 0 ? { abilities } : {}),
          ...(days !== undefined ? { expiresInDays: Number(days) } : {}),
          ...(team !== undefined ? { team } : {}),
        })
        ctx.out.success(
          passwordMessage('token_done', {
            name: created.token.name,
            id: created.token.id,
            email: created.email,
            abilities: created.token.abilities.join(', '),
            expires: when(created.token.expiresAt),
          }),
        )
        ctx.out.info(passwordMessage('token_once'))
        // The secret on its own line, so `| tail -n 1` (or copying the line) gets exactly it.
        if (ctx.out.raw) ctx.out.raw(created.plainText)
        else ctx.out.line(created.plainText)
        if (created.team !== null)
          ctx.out.info(
            passwordMessage('token_team_bound', {
              team: created.team.slug ?? created.team.name,
              id: created.team.id,
              email: created.email,
            }),
          )
        else if (created.teams && (await teamsEnabled(ctx.requireProject().root)))
          ctx.out.info(passwordMessage('token_team_hint', { email: created.email }))
        return {
          data: {
            id: created.token.id,
            userId: created.userId,
            email: created.email,
            name: created.token.name,
            abilities: created.token.abilities,
            expiresAt: created.token.expiresAt,
            teamId: created.token.teamId,
            plainText: created.plainText,
          },
        }
      } finally {
        await idp.close()
      }
    })
  },
}

/** `auth:token:list <email>`: an account's tokens (ids, names, abilities, dates; never a secret). */
const tokenListCommand: AuthCommand = {
  name: 'auth:token:list',
  description: "List an account's API tokens (never the tokens themselves)",
  details:
    "Shows each token's id, name, abilities, last use and expiry. A token itself is shown only once, when it is created. Revoke one with node strut auth:token:revoke <email> <id>.",
  args: { email: { description: 'Email address of the account (or --email)' } },
  flags: {
    email: {
      type: 'string',
      description: 'Email address of the account (instead of the argument)',
    },
  },
  examples: ['node strut auth:token:list ci@example.com'],
  async run(ctx) {
    const email = str(ctx.args?.['email']) ?? str(ctx.flags['email'])
    if (!email) return usage(ctx, passwordMessage('token_list_usage'))
    return guarded(ctx, async () => {
      const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
      try {
        const tokens = await idp.listTokens({ email })
        if (tokens.length === 0) ctx.out.info(passwordMessage('token_none', { email }))
        for (const t of tokens)
          ctx.out.line(
            `${t.id}  ${printable(t.name)}  [${t.abilities.join(', ')}]  team ${t.teamId ?? 'none'}  last used ${when(t.lastUsedAt)}  expires ${when(t.expiresAt)}`,
          )
        return { data: { email, tokens } }
      } finally {
        await idp.close()
      }
    })
  },
}

/** `auth:token:revoke <email> <id>`: revoke one token; it stops working at once. */
const tokenRevokeCommand: AuthCommand = {
  name: 'auth:token:revoke',
  description: "Revoke one of an account's API tokens",
  details:
    "Revokes the token with this id (see node strut auth:token:list). It stops working on the next request. An id that is not one of this account's tokens changes nothing (exit 3).",
  args: {
    email: { description: 'Email address of the account (or --email)' },
    id: { description: 'The token id (or --id)' },
  },
  flags: {
    email: {
      type: 'string',
      description: 'Email address of the account (instead of the argument)',
    },
    id: { type: 'string', description: 'The token id (instead of the argument)' },
  },
  examples: ['node strut auth:token:revoke ci@example.com 0193b6d2-7c41-7a40-9d1e-5b8f2a6c0e11'],
  async run(ctx) {
    const email = str(ctx.args?.['email']) ?? str(ctx.flags['email'])
    const id = str(ctx.args?.['id']) ?? str(ctx.flags['id'])
    if (!email || !id) return usage(ctx, passwordMessage('token_revoke_usage'))
    return guarded(ctx, async () => {
      const idp = await openIdentityAdmin({ root: ctx.requireProject().root })
      try {
        await idp.revokeToken({ email, id })
        ctx.out.success(passwordMessage('token_revoked', { email, id }))
        return { data: { email, id, revoked: true } }
      } finally {
        await idp.close()
      }
    })
  },
}

/** Every command auth contributes. */
const commands: readonly AuthCommand[] = Object.freeze([
  installCommand,
  migrationCommand,
  createUserCreateCommand(),
  createUserPasswordCommand(),
  tokenCreateCommand,
  tokenListCommand,
  tokenRevokeCommand,
  tenantCreateCommand,
  memberAddCommand,
  guardedCommand(createKitCommand()),
])
export default commands
