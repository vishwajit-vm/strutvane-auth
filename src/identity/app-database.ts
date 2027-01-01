/**
 * Where an app's database is, read the way the framework reads it.
 *
 * Why this exists: the skeleton's `config/database.ts` (framework 0.2) is flat (`default`, `host`,
 * `port`, `database`, `username`, `socket`, `sslmode`, `ssl_ca`, `test_database`) and holds no
 * secret: `DB_PASSWORD` and `DB_URL` are read from the environment when a connection opens: the
 * environment the app booted with (process environment + `.env`, passed in as `env`), which is not
 * `process.env` inside a running app (acceptance N-02). Auth
 * opens its own small pool (PostgreSQL) or the same file (SQLite), so it must resolve exactly the
 * database the framework, `node strut migrate` and the seeders use. Rather than re-implement those
 * rules (URL parsing, TLS modes, production refusals, the test database), this hands the same
 * inputs to the framework's own `databaseSettings` (`@strutvane/framework/database`, present in
 * every framework of the peer range `^0.2.0-next.0`).
 *
 * The older shape with a `connection` object (`{ default: 'postgres', connection: { url } }`) is
 * still read by `poolOptionsFrom` / `sqliteFileFrom` in `app-identity.ts`.
 *
 * Failure scenarios (fail closed, the fix in the message, never a secret value):
 * - a wrong `DB_*` value (an unknown engine, a bad port or URL, an unknown TLS mode);
 * - plaintext to another machine in production, refused like the framework refuses it.
 *
 * @module
 */
import type { DatabaseSettings } from '@strutvane/framework/database'
import { IdentitySetupError } from './identity-setup-error.ts'

/** The `config/database.ts` section (any object: only its known keys are read). */
type Section = object | undefined

/** The process environment, or any `KEY=value` record (tests). */
export type EnvRecord = Readonly<Record<string, string | undefined>>

/**
 * `config/database.ts` keys → the `DB_*` names the framework reads (its `databaseEnv`). A value
 * in the config file wins over `.env`, like every other config value.
 */
const CONFIG_KEYS: readonly (readonly [string, string])[] = [
  ['default', 'DB_CONNECTION'],
  ['url', 'DB_URL'],
  ['host', 'DB_HOST'],
  ['port', 'DB_PORT'],
  ['database', 'DB_DATABASE'],
  ['username', 'DB_USERNAME'],
  ['password', 'DB_PASSWORD'],
  ['socket', 'DB_SOCKET'],
  ['sslmode', 'DB_SSLMODE'],
  ['ssl_ca', 'DB_SSL_CA'],
]

/**
 * Every environment key the framework's `databaseSettings` reads for the default connection
 * (framework 0.5.x and 0.6.x), plus `APP_ENV` and `APP_KEY`. The provider copies these from the
 * framework's loaded environment (`app.env(name)`: process environment + `.env`), so auth connects
 * with exactly the values the app does; `test/app-database.test.ts` checks the list against the
 * framework. A key an older framework of the peer range doesn't read is copied and never used.
 */
export const DATABASE_ENV_KEYS: readonly string[] = [
  'APP_ENV',
  'APP_KEY',
  'DB_CONNECTION',
  'DB_URL',
  'DB_HOST',
  'DB_PORT',
  'DB_DATABASE',
  'DB_USERNAME',
  'DB_PASSWORD',
  'DB_SOCKET',
  'DB_SSLMODE',
  'DB_SSL_CA',
  'DB_UNSAFE_NO_TLS',
  'DB_UNSAFE_PRIVILEGED_ROLE',
  'DB_STATEMENT_TIMEOUT_MS',
  'DB_QUERY_CANCEL',
  'DB_MAX_CANCELS',
  // Framework 0.5.1+: how often PostgreSQL checks for a closed client, and how long a connection
  // whose statement outlived its caller is held before release.
  'DB_CLIENT_CHECK_INTERVAL_MS',
  'DB_RELEASE_CEILING_MS',
  // Framework 0.6.0+ (RFC-0007 amendment 1), MySQL/MariaDB only: how a `caching_sha2_password`
  // sign-in without TLS gets the server's RSA public key, which mysql2 3.26+ no longer fetches
  // over plaintext by default. `DB_SERVER_PUBLIC_KEY` names a PEM file (pinned key, resolved
  // against the project root); `DB_ALLOW_PUBLIC_KEY_RETRIEVAL=true` lets mysql2 ask the server.
  // Without them, an app that signs in this way would boot but auth's own connection (when it
  // opens one) would be refused. TLS (`DB_SSLMODE`) avoids both.
  'DB_SERVER_PUBLIC_KEY',
  'DB_ALLOW_PUBLIC_KEY_RETRIEVAL',
  'DB_MIGRATION_URL',
  'DB_MIGRATION_USERNAME',
  'DB_MIGRATION_PASSWORD',
]

/** How long a pool waits for a database connection before failing (fail closed). */
export const CONNECT_TIMEOUT_MS = 10_000

/** A config value as text (numbers too: a port), or undefined when unset or empty. */
function text(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  return typeof value === 'string' && value.trim() !== '' ? value : undefined
}

/**
 * The `DB_*` values the app connects with: the environment first, `config/database.ts` over it,
 * then `test_database` when the app runs with `APP_ENV=testing` (so `npm test` never touches local
 * data). `APP_ENV` is set to `environment`, which decides the production TLS rules.
 *
 * @example
 * appDatabaseEnv({ default: 'pgsql', host: 'db' }, process.env, 'local')['DB_HOST'] // 'db'
 */
export function appDatabaseEnv(
  section: Section,
  env: EnvRecord,
  environment: string,
): Record<string, string | undefined> {
  const values = (section ?? {}) as Readonly<Record<string, unknown>>
  const merged: Record<string, string | undefined> = { ...env }
  for (const [key, name] of CONFIG_KEYS) {
    const value = text(values[key])
    if (value !== undefined) merged[name] = value
  }
  const testDatabase = text(values['test_database'])
  if (environment === 'testing' && testDatabase !== undefined) merged['DB_DATABASE'] = testDatabase
  merged['APP_ENV'] = environment
  return merged
}

/** Options for {@link appDatabaseSettings}. */
export interface AppDatabaseSettingsOptions {
  /** The project root (a relative SQLite file resolves against it). */
  readonly root: string
  /** `APP_ENV` as the app resolved it (`config/app.ts` `env`); default `production`. */
  readonly environment?: string | undefined
  /** The environment the secrets come from. Default: `process.env`. */
  readonly env?: EnvRecord
  /**
   * The engine, when the section names none and it is known from elsewhere (the dialect of the
   * framework's bound `Database`). Wins over `DB_CONNECTION`.
   */
  readonly engine?: string | undefined
}

/**
 * The resolved settings of the app's default database, from the flat `config/database.ts`
 * section and the environment, through the framework's own reader.
 *
 * @example
 * const settings = await appDatabaseSettings(config.database, { root, environment: 'local' })
 * settings.connection // 'sqlite'
 * settings.filename // '/srv/app/database/database.sqlite'
 */
export async function appDatabaseSettings(
  section: Section,
  options: AppDatabaseSettingsOptions,
): Promise<DatabaseSettings> {
  const environment = options.environment?.trim().toLowerCase() || 'production'
  const env = appDatabaseEnv(section, options.env ?? process.env, environment)
  if (options.engine !== undefined) env['DB_CONNECTION'] = options.engine
  // Loaded on first use: apps that keep identity in memory never load the database layer.
  const { databaseSettings } = await import('@strutvane/framework/database')
  try {
    return databaseSettings(env, options.root)
  } catch (error) {
    const problems = (error as { problems?: unknown }).problems
    if (!Array.isArray(problems)) throw error
    // The framework's problems name the key and what is wrong, never the value of a secret.
    const lines = problems.map((p: { key?: unknown; message?: unknown }) =>
      `${String(p.key)} ${String(p.message)}`.trim(),
    )
    throw new IdentitySetupError(
      `config/database.ts / .env: the database settings are not valid: ${lines.join('; ')}. Fix the DB_* values in .env (see .env.example).`,
      { cause: error },
    )
  }
}

/**
 * node-postgres pool options for resolved settings: the framework's mapping (URL, or host or
 * socket, port, database, user, password; TLS from the mode), with auth's small pool and a
 * connect timeout. `require` encrypts without verifying the certificate; `verify-ca` and
 * `verify-full` verify it; `disable` and `prefer` connect without TLS (Node drivers can't fall
 * back), which the framework refuses for another machine in production.
 *
 * @example
 * new pg.Pool(poolOptionsFromSettings(await appDatabaseSettings(config.database, { root })))
 */
export function poolOptionsFromSettings(settings: DatabaseSettings): Record<string, unknown> {
  const mode = settings.sslMode
  const ssl =
    mode === 'require' || mode === 'verify-ca' || mode === 'verify-full'
      ? {
          rejectUnauthorized: mode !== 'require',
          ...(settings.sslCa !== undefined ? { ca: settings.sslCa } : {}),
        }
      : undefined
  return {
    ...(settings.url !== undefined
      ? { connectionString: settings.url }
      : {
          host: settings.socket ?? settings.host,
          port: settings.port,
          database: settings.database,
          user: settings.username,
          ...(settings.password !== undefined ? { password: settings.password } : {}),
        }),
    ...(ssl !== undefined ? { ssl } : {}),
    // Auth traffic is light: a small pool next to the framework's own.
    max: 5,
    application_name: 'strutvane-auth',
    // node-postgres waits forever for a connection by default: fail closed instead.
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
  }
}
