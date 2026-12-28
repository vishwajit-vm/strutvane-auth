/**
 * Which identity engine and store a Strutvane app runs on, chosen from `config/auth.ts` and
 * `config/database.ts`.
 *
 * | `identity` | `session.driver` | database | engine and store |
 * |---|---|---|---|
 * | `native` (default) | `database` (default when a database is configured) | PostgreSQL | native engine, PostgreSQL store: on the framework's `Database` when it is bound (one pool for the app), else a small pool of its own |
 * | `native` | `database` | SQLite | native engine, SQLite store on the same database file (`node:sqlite`) |
 * | `native` | `database` | MySQL or MariaDB | native engine, MySQL store on the framework's ORM `Connection`: the app's own (`DatabaseConnectionToken`) when it is bound, else one opened from the same settings |
 * | `native` | `memory` (asked for explicitly) | any | native engine in memory: tests. Refused in production |
 * | `native` | unset | none configured at all | native engine in memory with a warning, outside production only (a unit test's bare app) |
 * | `better-auth` | `database` | PostgreSQL | **deprecated** Better Auth adapter (ADR-0023) |
 *
 * The tables are the app's migrations (decision #2): its own `users` table, auth's columns on it
 * and auth's tables (`node strut auth:migration` copies the migrations, `node strut migrate` runs
 * them). Nothing here creates or alters a table.
 *
 * **Never a silent in-memory store.** Once a database is configured, auth runs on it or stops the
 * boot with the fix (acceptance N-03: a MySQL app used to fall back to memory, so nobody could sign
 * in, even in production). In production nothing is kept in memory, not even when asked for.
 *
 * **Where the connection settings come from.** The flat `config/database.ts` is resolved by the
 * framework's own reader with the environment the app booted with (`env`: the provider passes the
 * framework's merged process environment + `.env`), never from `process.env` alone (acceptance
 * N-02: `DB_PASSWORD` lives in `.env`, which the framework does not copy into `process.env`).
 *
 * Failure scenarios (each stops the boot with the fix in the message, fail closed):
 * - a database engine auth has no store for, or a session driver that is not built;
 * - an in-memory store in production, or no database at all in production;
 * - a persistent store without `APP_KEY` (every digest and signature derives from it);
 * - an auth table or an auth column of `users` does not exist yet (run the migrations);
 * - `pg` / `mysql2` (or, for Better Auth, `better-auth`) is not installed;
 * - the database accepts no connection within 10 s.
 *
 * Pools and files this module opens are closed by {@link AppIdentity.close}; a failed boot closes
 * them too. A framework `Database` passed in is the app's and is never closed here.
 *
 * @module
 */
import { isAbsolute, resolve } from 'node:path'
import type { Logger } from '@strutvane/framework/contracts'
import type { DatabaseSettings } from '@strutvane/framework/database'
import type { AuthConfig } from '../config.ts'
import { PLATFORM_ADMIN_ROLE, TEAM_OWNER_ROLE } from '../engine/config.ts'
import type { AuthEventSink } from '../engine/ports/events.ts'
import type { AuthMailer } from '../engine/ports/mailer.ts'
import type { AuthStore } from '../engine/ports/store.ts'
import type { MysqlConnectionLike } from '../engine/store/mysql.ts'
import {
  type FrameworkDatabaseLike,
  frameworkDatabaseClient,
  type PgPoolLike,
  type PostgresClient,
  pgPoolClient,
  postgresAuthStore,
  postgresCounterStore,
} from '../engine/store/postgres.ts'
import {
  appDatabaseSettings,
  CONNECT_TIMEOUT_MS,
  type EnvRecord,
  poolOptionsFromSettings,
} from './app-database.ts'
import type { GlobalRoles, IdentityEngine, PasswordResetDelivery } from './engine.ts'
import { IdentitySetupError } from './identity-setup-error.ts'
import {
  createNativeEngine,
  type NativeEngineOptions,
  type NativeIdentityEngine,
} from './native.ts'

/**
 * The `config/database.ts` section, as far as auth reads it: the skeleton's flat shape
 * (`default` is the engine, `database` the SQLite file) or a `connection` object.
 */
export interface AppDatabaseSection {
  readonly default?: string
  /** The database name, or the SQLite file relative to the project root (skeleton shape). */
  readonly database?: unknown
  /** The other keys of the skeleton's flat shape (read by the framework's `databaseSettings`). */
  readonly host?: unknown
  readonly port?: unknown
  readonly username?: unknown
  readonly socket?: unknown
  readonly sslmode?: unknown
  readonly ssl_ca?: unknown
  readonly test_database?: unknown
  readonly connection?: Readonly<Record<string, unknown>>
}

/** Options for {@link createAppIdentity}. */
export interface AppIdentityOptions {
  readonly auth: AuthConfig
  readonly appUrl: string
  readonly database?: AppDatabaseSection | undefined
  /** The framework's `Database` (`DatabaseToken`), shared when it is PostgreSQL. */
  readonly frameworkDatabase?: FrameworkDatabaseLike | undefined
  /**
   * The app's ORM connection (`DatabaseConnectionToken`), shared when the app runs on MySQL or
   * MariaDB. A function, so it is only resolved when it is used.
   */
  readonly frameworkConnection?: (() => MysqlConnectionLike) | undefined
  /**
   * The environment the database settings come from: the app's merged process environment and
   * `.env`, as the framework loaded it (`DB_PASSWORD`, `DB_URL`, … are read here, not from the
   * config file). Default: `process.env` (the CLI loads `.env` into it first).
   */
  readonly env?: EnvRecord | undefined
  /** The project root (relative SQLite file names resolve against it). Default: the cwd. */
  readonly root?: string
  /**
   * `APP_ENV` as the app resolved it (`config/app.ts` `env`). Decides the production TLS rules and
   * whether `test_database` is used, as in the framework. Default: `process.env.APP_ENV`, else
   * `production` (the strict rules).
   */
  readonly environment?: string | undefined
  /** `APP_KEY`. Default: `process.env.APP_KEY`. Required for a persistent store. */
  readonly appKey?: string | undefined
  /**
   * The tenant header a token request names its team in (`config/tenancy.ts` `header`), the same
   * one the provider's tenancy header resolver reads. Default `X-Tenant-Id`.
   */
  readonly tenantHeader?: string | undefined
  readonly logger: Pick<Logger, 'warn' | 'error'>
  /** Engine settings derived from `config/auth.ts` (features, passwords, sessions…). */
  readonly engineConfig?: NativeEngineOptions['config']
  readonly mailer?: AuthMailer
  readonly events?: AuthEventSink
  readonly globalRoles?: GlobalRoles
  readonly defaultRoles?: readonly string[]
  readonly deliverPasswordReset: PasswordResetDelivery
  /**
   * Check that the auth tables exist (default `true`). The migration command turns it off: it runs
   * precisely because they don't.
   */
  readonly verifyTables?: boolean
}

/** The engine an app runs on, and how to release it. */
export interface AppIdentity {
  readonly engine: IdentityEngine
  /** The native engine, when the app runs on it (the provider mounts its routes). */
  readonly native: NativeIdentityEngine | undefined
  /** `database` (persistent) or `memory`. */
  readonly driver: 'database' | 'memory'
  /** The SQL dialect of a persistent store. */
  readonly dialect?: 'postgres' | 'sqlite' | 'mysql'
  /** The SQL that creates the missing tables (the deprecated Better Auth adapter only). */
  compileMigrations?(): Promise<string>
  /** Whether any auth table or auth column of `users` is missing (persistent driver only). */
  tablesMissing?(): Promise<boolean>
  close(): Promise<void>
}

export { IdentitySetupError } from './identity-setup-error.ts'

/** Table for the shared rate-limit counters of the deprecated Better Auth adapter. */
export const RATE_LIMIT_TABLE = 'strutvane_rate_limits'

/** Every table the native engine needs (checked at boot). `users` is the app's own. */
const NATIVE_TABLES = [
  'users',
  'user_roles',
  'auth_sessions',
  'auth_one_time_tokens',
  'two_factor_recovery_codes',
  'passkeys',
  'personal_access_tokens',
  'teams',
  'team_members',
  'team_invitations',
  'auth_counters',
] as const

/** The columns auth's migration adds to the app's `users` table (checked at boot). */
const USER_COLUMNS = [
  'two_factor_secret',
  'two_factor_confirmed_at',
  'two_factor_last_step',
  'current_team_id',
] as const

/** One query that fails when any auth table or auth column of `users` is missing. */
const SCHEMA_PROBE = `SELECT ${USER_COLUMNS.map((c) => `users.${c}`).join(', ')} FROM ${NATIVE_TABLES.join(', ')} LIMIT 0`

const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined)
const num = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v)
    ? v
    : typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))
      ? Number(v)
      : undefined

/** The database driver named by `config/database.ts`. */
function driverOf(db: AppDatabaseSection | undefined): string | undefined {
  return str(db?.connection?.['driver']) ?? db?.default
}

/**
 * Is this database section PostgreSQL?
 *
 * @example
 * isPostgres({ default: 'postgres' }) // true
 */
export function isPostgres(db: AppDatabaseSection | undefined): boolean {
  return isPostgresName(driverOf(db))
}

const isPostgresName = (driver: string | undefined): boolean =>
  driver === 'postgres' ||
  driver === 'pgsql' ||
  driver === 'postgresql' ||
  driver === 'azure-postgres'

/**
 * The framework's flat `config/database.ts` (the skeleton's: `default`, `host`, `database`, …,
 * secrets only in the environment), as opposed to the older shape with a `connection` object.
 * The flat shape is resolved by the framework's own reader (`app-database.ts`), so auth opens
 * exactly the database the app, `migrate` and the seeders use.
 */
const isFlatShape = (db: AppDatabaseSection | undefined): boolean => db?.connection === undefined

/** The resolved settings of a flat section (see {@link isFlatShape}). */
function flatSettings(options: AppIdentityOptions) {
  return appDatabaseSettings(options.database, {
    root: options.root ?? process.cwd(),
    environment: options.environment ?? process.env['APP_ENV'],
    ...(options.env === undefined ? {} : { env: options.env }),
    // A section without an engine gets it from the framework's bound `Database`.
    engine:
      driverOf(options.database) === undefined ? options.frameworkDatabase?.dialect : undefined,
  })
}

/**
 * node-postgres pool options from the generated `config/database.ts` shape (url, or host, port,
 * database, user, password, ssl, pool). `ssl: true` verifies certificates.
 *
 * @example
 * new pg.Pool(poolOptionsFrom({ default: 'postgres', connection: { url: env.DB_URL } }))
 */
export function poolOptionsFrom(db: AppDatabaseSection | undefined): Record<string, unknown> {
  const c = db?.connection ?? {}
  const pool = (c['pool'] ?? {}) as { min?: unknown; max?: unknown }
  const ssl = c['ssl']
  const out: Record<string, unknown> = {
    // Auth traffic is light: a small pool next to the framework's own.
    max: Math.min(num(pool.max) ?? 5, 5),
    application_name: 'strutvane-auth',
    // node-postgres waits forever for a connection by default: a black-holed or wedged database
    // would hang the boot and every authenticated request. Give up and fail closed instead.
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
  }
  if (str(c['url'])) out['connectionString'] = str(c['url'])
  for (const key of ['host', 'database', 'user', 'password'] as const)
    if (str(c[key])) out[key] = str(c[key])
  if (num(c['port']) !== undefined) out['port'] = num(c['port'])
  if (ssl === true) out['ssl'] = { rejectUnauthorized: true }
  else if (typeof ssl === 'object' && ssl !== null) out['ssl'] = ssl
  return out
}

/**
 * The SQLite file of `config/database.ts`: the skeleton's `database` key, `connection.filename`
 * or a `file:` url (default `database/database.sqlite`, the framework's), resolved against the
 * project root. `undefined` when it is not a file (`:memory:`, a remote libSQL url).
 *
 * @example
 * sqliteFileFrom({ default: 'sqlite', database: 'database/app.sqlite' }, '/app') // '/app/database/app.sqlite'
 */
export function sqliteFileFrom(
  db: AppDatabaseSection | undefined,
  root: string,
): string | undefined {
  const c = db?.connection ?? {}
  const url = str(c['url'])
  let file: string | undefined
  if (url?.startsWith('file:'))
    file = decodeURIComponent(new URL(url).pathname).replace(/^\/([A-Za-z]:)/, '$1')
  else if (url === undefined)
    file = str(c['filename']) ?? str(db?.database) ?? 'database/database.sqlite'
  if (file === undefined || file === ':memory:') return undefined
  return isAbsolute(file) ? file : resolve(root, file)
}

/** A SQLite file name, or `undefined` for an in-memory database (no persistence). */
const sqliteFile = (file: string | undefined): string | undefined =>
  file === undefined || file === ':memory:' ? undefined : file

async function importOrExplain<T>(load: () => Promise<T>, what: string, fix: string): Promise<T> {
  try {
    return await load()
  } catch (error) {
    const code = (error as { code?: unknown }).code
    if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND')
      throw new IdentitySetupError(`${what} is not installed. ${fix}`, { cause: error })
    throw error
  }
}

/** The app key, or a setup error naming the fix. */
function requireAppKey(options: AppIdentityOptions): string {
  const key = options.appKey ?? process.env['APP_KEY']
  if (typeof key !== 'string' || key.length < 32)
    throw new IdentitySetupError(
      'APP_KEY is missing or too short: persistent sign-in derives every digest and signature from it. Generate one with `node strut key:generate`.',
    )
  return key
}

const MIGRATIONS_HINT =
  "The auth tables (or the auth columns of users) do not exist yet. Run `node strut auth:migration` (it copies @strutvane/auth's migrations into database/migrations), then `node strut migrate`."

/**
 * Move teams made before the team role was `owner`: their creators (and pending invitations) hold
 * `admin`, which is now only a platform role and grants nothing inside a team. Idempotent (an
 * UPDATE of the rows that still say `admin`), so it runs on every boot of a persistent store; it
 * changes rows, never a table.
 */
async function upgradeTeamRoles(store: AuthStore, logger: Pick<Logger, 'warn'>): Promise<void> {
  const moved = await store.renameTeamRole(PLATFORM_ADMIN_ROLE, TEAM_OWNER_ROLE)
  if (moved > 0)
    logger.warn('auth: team memberships and invitations moved from the admin role to owner', {
      rows: moved,
    })
}

type NativeFactory = (extra?: Partial<NativeEngineOptions>) => NativeIdentityEngine

/**
 * Create the engine for an app (see the module docs for the selection rules).
 *
 * @example
 * const identity = await createAppIdentity({ auth, appUrl, database, logger, deliverPasswordReset })
 * const { actor } = await identity.engine.authenticate(request)
 */
export async function createAppIdentity(options: AppIdentityOptions): Promise<AppIdentity> {
  const { auth, logger } = options
  if (auth.identity === 'better-auth') return betterAuthIdentity(options)
  const native: NativeFactory = (extra = {}) =>
    createNativeEngine({
      baseURL: options.appUrl,
      ...(options.engineConfig ? { config: options.engineConfig } : {}),
      ...(auth.trustedProxies ? { trustedProxies: auth.trustedProxies } : {}),
      ...(options.tenantHeader !== undefined ? { tenantHeader: options.tenantHeader } : {}),
      deliverPasswordReset: options.deliverPasswordReset,
      ...(options.mailer ? { mailer: options.mailer } : {}),
      ...(options.events ? { events: options.events } : {}),
      ...(options.globalRoles ? { globalRoles: options.globalRoles } : {}),
      ...(options.defaultRoles ? { defaultRoles: options.defaultRoles } : {}),
      logger,
      onUnexpectedError: (context, error) =>
        logger.error('auth engine failure', {
          context,
          error: error instanceof Error ? error.message : String(error),
        }),
      ...extra,
    })
  const memory = (): AppIdentity => {
    const engine = native()
    return { engine, native: engine, driver: 'memory', close: async () => undefined }
  }
  const requested = auth.session?.driver
  const production = isProduction(options.environment ?? process.env['APP_ENV'])
  if (requested === 'memory') {
    if (production) throw new IdentitySetupError(MEMORY_IN_PRODUCTION)
    return memory()
  }
  if (requested !== undefined && requested !== 'database')
    throw new IdentitySetupError(
      `config/auth.ts: session driver "${requested}" is not built. Remove session.driver (or set it to "database") to keep accounts in the app's database.`,
    )
  // A database is configured by the app's config/database.ts (or a bound framework `Database`).
  // The framework's default connection alone is not one: it exists in every app, even without a
  // config/database.ts, and points at a MySQL server nobody set up.
  const configured = options.database !== undefined || options.frameworkDatabase !== undefined
  if (!configured) {
    if (requested === 'database' || production)
      throw new IdentitySetupError(
        'config/database.ts: no database is configured, so accounts and sessions would be kept in memory and lost on restart. Configure the database (DB_CONNECTION and the other DB_* keys in .env), then run `node strut auth:migration` and `node strut migrate`.',
      )
    logger.warn(
      'auth: no database is configured; accounts and sessions are kept in memory and lost on restart (refused in production)',
    )
    return memory()
  }
  const settings =
    options.database !== undefined && isFlatShape(options.database)
      ? await flatSettings(options)
      : undefined
  const engine = engineName(
    settings?.connection ??
      driverOf(options.database) ??
      options.frameworkDatabase?.dialect ??
      options.frameworkConnection?.().grammar.dialect,
  )
  if (engine === 'postgres') return postgresIdentity(options, native, settings)
  if (engine === 'sqlite') return sqliteIdentity(options, native, settings)
  if (engine === 'mysql') return mysqlIdentity(options, native, settings)
  throw new IdentitySetupError(
    `config/database.ts: auth keeps accounts in MySQL, MariaDB, PostgreSQL or SQLite, not in "${engine ?? 'an unnamed engine'}". Set DB_CONNECTION to mysql, mariadb, pgsql or sqlite.`,
  )
}

const MEMORY_IN_PRODUCTION =
  'config/auth.ts: session.driver "memory" keeps accounts and sessions in memory, which is refused in production (they would be lost on every restart, and each server would have its own). Remove session.driver to keep them in the app\'s database.'

/** Is this `APP_ENV` production? */
const isProduction = (environment: string | undefined): boolean =>
  environment?.trim().toLowerCase() === 'production'

/** The engine family of a driver or dialect name, or the name itself when auth has no store for it. */
function engineName(name: string | undefined): string | undefined {
  if (isPostgresName(name)) return 'postgres'
  if (name === 'mysql' || name === 'mariadb') return 'mysql'
  return name
}

async function mysqlIdentity(
  options: AppIdentityOptions,
  native: NativeFactory,
  resolved: DatabaseSettings | undefined,
): Promise<AppIdentity> {
  const appKey = requireAppKey(options)
  const shared = options.frameworkConnection?.()
  let connection: MysqlConnectionLike
  let close: () => Promise<void> = async () => undefined
  if (shared !== undefined && isMysqlDialect(shared.grammar.dialect)) {
    // The app's own connection: one pool, the settings the framework resolved from `.env`.
    connection = shared
  } else {
    if (resolved === undefined)
      throw new IdentitySetupError(
        'config/database.ts: MySQL and MariaDB are read from the flat config/database.ts (default, host, port, database, username; DB_PASSWORD / DB_URL in .env), not from a `connection` object. Use the shape `node strut install:auth` and new apps have.',
      )
    const { openDatabase } = await import('@strutvane/framework/database')
    const opened = await importOrExplain(
      () => openDatabase(resolved),
      'mysql2',
      'Install it: npm install mysql2 (it is the MySQL and MariaDB driver).',
    )
    connection = opened
    close = () => opened.close()
  }
  try {
    const tablesMissing = async (): Promise<boolean> => {
      try {
        await connection.run(await schemaProbe())
        return false
      } catch (error) {
        if (isMissingSchemaError(error)) return true
        throw error
      }
    }
    if (options.verifyTables !== false && (await tablesMissing()))
      throw new IdentitySetupError(MIGRATIONS_HINT)
    const { mysqlAuthStore, mysqlCounterStore } = await import('../engine/store/mysql.ts')
    const store = mysqlAuthStore(connection, { logger: options.logger })
    if (!(await tablesMissing())) await upgradeTeamRoles(store, options.logger)
    const engine = native({ appKey, store, counters: mysqlCounterStore(connection) })
    return { engine, native: engine, driver: 'database', dialect: 'mysql', tablesMissing, close }
  } catch (error) {
    await close().catch(() => undefined)
    throw error
  }
}

const isMysqlDialect = (dialect: string): boolean => dialect === 'mysql' || dialect === 'mariadb'

/** {@link SCHEMA_PROBE} as an ORM fragment (identifiers quoted for the engine). */
async function schemaProbe() {
  const { sql } = await import('@strutvane/framework/database')
  return sql`SELECT ${sql.join(
    USER_COLUMNS.map((c) => sql`${sql.id('users')}.${sql.id(c)}`),
    ', ',
  )} FROM ${sql.join(
    NATIVE_TABLES.map((t) => sql.id(t)),
    ', ',
  )} LIMIT 0`
}

/** A missing table or column, as MySQL and MariaDB report it (anywhere in the cause chain). */
function isMissingSchemaError(error: unknown): boolean {
  for (let e: unknown = error, depth = 0; e instanceof Error && depth < 5; depth++) {
    const { code, errno } = e as { code?: unknown; errno?: unknown }
    if (code === 'ER_NO_SUCH_TABLE' || code === 'ER_BAD_FIELD_ERROR') return true
    if (errno === 1146 || errno === 1054) return true
    e = (e as { cause?: unknown }).cause
  }
  return false
}

async function postgresIdentity(
  options: AppIdentityOptions,
  native: NativeFactory,
  resolved: DatabaseSettings | undefined,
): Promise<AppIdentity> {
  const appKey = requireAppKey(options)
  let client: PostgresClient
  let close: () => Promise<void> = async () => undefined
  if (options.frameworkDatabase?.dialect === 'postgres') {
    client = frameworkDatabaseClient(options.frameworkDatabase)
  } else {
    const pg = await importOrExplain(
      () => import('pg'),
      'pg',
      'Install it: npm install pg (it is the PostgreSQL driver).',
    )
    const Pool = (pg.default ?? pg).Pool
    const pool = new Pool(
      resolved !== undefined
        ? poolOptionsFromSettings(resolved)
        : isFlatShape(options.database)
          ? poolOptionsFromSettings(await flatSettings(options))
          : poolOptionsFrom(options.database),
    )
    // An idle client losing its connection must not crash the process.
    pool.on('error', (error: Error) =>
      options.logger.error('auth database pool error', { error: error.message }),
    )
    client = pgPoolClient(pool as unknown as PgPoolLike)
    close = () => pool.end()
  }
  try {
    const tablesMissing = async (): Promise<boolean> => {
      try {
        await client.query(SCHEMA_PROBE)
        return false
      } catch (error) {
        const code = (error as { code?: unknown }).code
        if (code === '42P01' || code === '42703') return true // undefined_table / undefined_column
        throw error
      }
    }
    if (options.verifyTables !== false && (await tablesMissing()))
      throw new IdentitySetupError(MIGRATIONS_HINT)
    const store = postgresAuthStore(client, { logger: options.logger })
    if (!(await tablesMissing())) await upgradeTeamRoles(store, options.logger)
    const engine = native({ appKey, store, counters: postgresCounterStore(client) })
    return {
      engine,
      native: engine,
      driver: 'database',
      dialect: 'postgres',
      tablesMissing,
      close,
    }
  } catch (error) {
    await close().catch(() => undefined)
    throw error
  }
}

async function sqliteIdentity(
  options: AppIdentityOptions,
  native: NativeFactory,
  resolved: DatabaseSettings | undefined,
): Promise<AppIdentity> {
  const appKey = requireAppKey(options)
  const file = isFlatShape(options.database)
    ? sqliteFile((resolved ?? (await flatSettings(options))).filename)
    : sqliteFileFrom(options.database, options.root ?? process.cwd())
  if (file === undefined)
    throw new IdentitySetupError(
      'config/database.ts: persistent sign-in on SQLite needs a database file (connection.filename), not :memory: or a remote URL',
    )
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(file)
  try {
    const tablesMissing = async (): Promise<boolean> => {
      try {
        db.prepare(SCHEMA_PROBE)
        return false
      } catch (error) {
        // node:sqlite reports "no such table" / "no such column" while preparing.
        if (/no such (?:table|column)/.test(error instanceof Error ? error.message : ''))
          return true
        throw error
      }
    }
    if (options.verifyTables !== false && (await tablesMissing()))
      throw new IdentitySetupError(MIGRATIONS_HINT)
    const { sqliteAuthStore, sqliteCounterStore } = await import('../engine/store/sqlite.ts')
    const store = sqliteAuthStore(db, { logger: options.logger })
    if (!(await tablesMissing())) await upgradeTeamRoles(store, options.logger)
    const engine = native({ appKey, store, counters: sqliteCounterStore(db) })
    return {
      engine,
      native: engine,
      driver: 'database',
      dialect: 'sqlite',
      tablesMissing,
      close: async () => db.close(),
    }
  } catch (error) {
    db.close()
    throw error
  }
}

/** The deprecated Better Auth adapter (ADR-0023): only when `identity: 'better-auth'` is set. */
async function betterAuthIdentity(options: AppIdentityOptions): Promise<AppIdentity> {
  const { auth, logger } = options
  if (auth.session?.driver !== undefined && auth.session.driver !== 'database')
    throw new IdentitySetupError(
      'config/auth.ts: identity "better-auth" (deprecated) runs only with session.driver "database"',
    )
  if (!isPostgres(options.database))
    throw new IdentitySetupError(
      'config/auth.ts: identity "better-auth" (deprecated) needs PostgreSQL; remove `identity` to use the native engine',
    )
  if (typeof auth.secret !== 'string' || auth.secret.length < 32)
    throw new IdentitySetupError(
      'config/auth.ts: `secret` (AUTH_SECRET) must be at least 32 random characters for the Better Auth adapter',
    )
  const pg = await importOrExplain(
    () => import('pg'),
    'pg',
    'Install it: npm install pg (it is the PostgreSQL driver).',
  )
  const { createBetterAuthEngine } = await importOrExplain(
    () => import('./better-auth.ts'),
    'better-auth',
    'The deprecated Better Auth adapter needs it: npm install better-auth@1.7.23 (or remove `identity: "better-auth"` to use the native engine).',
  )
  const { postgresRateLimitStore } = await import('../postgres/rate-limit-store.ts')
  const Pool = (pg.default ?? pg).Pool
  const pool = new Pool(poolOptionsFrom(options.database))
  pool.on('error', (error: Error) =>
    logger.error('auth database pool error', { error: error.message }),
  )
  try {
    const engine = createBetterAuthEngine({
      pool,
      baseURL: options.appUrl,
      secret: auth.secret,
      deliverPasswordReset: options.deliverPasswordReset,
      rateLimitStore: postgresRateLimitStore(pool, { table: RATE_LIMIT_TABLE }),
      ...(auth.trustedProxies ? { trustedProxies: auth.trustedProxies } : {}),
      logger,
      onUnexpectedError: (context, error) =>
        logger.error('auth engine failure', {
          context,
          error: error instanceof Error ? error.message : String(error),
        }),
      ...(options.globalRoles ? { globalRoles: options.globalRoles } : {}),
    })
    const tablesMissing = async (): Promise<boolean> => {
      try {
        await pool.query(
          `SELECT 1 FROM "user", "session", "organization", "member", ${RATE_LIMIT_TABLE} LIMIT 0`,
        )
        return false
      } catch (error) {
        if ((error as { code?: unknown }).code === '42P01') return true // undefined_table
        throw error
      }
    }
    if (options.verifyTables !== false && (await tablesMissing()))
      throw new IdentitySetupError(
        'The Better Auth tables do not exist yet. Run `node strut auth:migration`, then `node strut migrate`.',
      )
    return {
      engine,
      native: undefined,
      driver: 'database',
      dialect: 'postgres',
      compileMigrations: () => engine.compileMigrations(),
      tablesMissing,
      close: () => pool.end(),
    }
  } catch (error) {
    await pool.end().catch(() => undefined)
    throw error
  }
}
