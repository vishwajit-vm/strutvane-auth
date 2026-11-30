/**
 * The skeleton's `config/app.ts` and `config/database.ts`, byte for byte (strutvane-skeleton
 * branch release/0.2, 123dcaf, `template/config/`), as every new app gets them: each file
 * default-exports the framework's `defineConfig((env) => ({ ... }))`, a `{ build }` definition, not
 * a plain object. Auth must read the app's database from these files (regression: auth:user:create
 * fell back to memory on a SQLite app, 2026-11-30).
 *
 * {@link writeSkeletonConfig} renders the create-time placeholders and points the framework import
 * at this repo's copy (a temp project outside the repo cannot resolve the bare specifier).
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

/** `template/config/app.ts`, verbatim. */
export const SKELETON_APP_CONFIG =
  "// Application settings (Laravel's config/app.php). Per-machine values come from .env; the\n// fallbacks here are what a fresh clone gets before `npm run setup` writes .env.\n//\n// Each value is typed from its reader: `env.boolean('APP_DEBUG')` makes `config('app.debug')` a\n// boolean. A wrong value (APP_DEBUG=yes) stops the boot with a message that names the key.\nimport { APP_ENVIRONMENTS, defineConfig } from '@strutvane/framework'\n\nexport default defineConfig((env) => ({\n  /** Shown in the UI, in mail and in log lines. */\n  name: env.string('APP_NAME', '{{APP_NAME}}'),\n  /** local, testing, staging or production. Unknown values stop the boot. */\n  env: env.oneOf('APP_ENV', APP_ENVIRONMENTS, 'production'),\n  /**\n   * Detailed error pages. Only honoured with APP_ENV=local or testing: the framework refuses to\n   * show stack traces in production even when this is true.\n   */\n  debug: env.boolean('APP_DEBUG', false),\n  /** The public URL; https here makes the session cookie Secure with the __Host- prefix. */\n  url: env.url('APP_URL', 'http://localhost:3000'),\n  /** The port `node strut dev` and `node strut start` listen on (--port wins). */\n  port: env.integer('APP_PORT', 3000),\n  /**\n   * How many proxies you run in front of the app (0 to 32; 0 = none). Only their X-Forwarded-*\n   * headers are trusted, so a client can't fake its address or the https scheme.\n   */\n  trustProxy: env.integer('TRUST_PROXY', 0),\n  /**\n   * The one root secret: cookies, sessions, signed URLs and encrypted columns all derive their\n   * keys from it. Required: `node strut key:generate` writes it into .env (never into\n   * .env.example). No fallback on purpose, so a missing key stops the boot instead of running\n   * with a guessable one.\n   */\n  key: env.string('APP_KEY'),\n  /**\n   * Keys that were replaced by `node strut key:rotate`, comma-separated. Old cookies and\n   * encrypted values keep working until they are re-encrypted with the new key.\n   */\n  previous_keys: env.string('APP_PREVIOUS_KEYS', ''),\n  /** Language tag such as en or pt-BR. */\n  locale: env.string('APP_LOCALE', '{{APP_LOCALE}}'),\n  /** IANA time zone such as UTC or Europe/Berlin. Dates are stored in UTC either way. */\n  timezone: env.string('APP_TIMEZONE', '{{APP_TIMEZONE}}'),\n  /** ISO 4217 currency code for money columns and formatting. */\n  currency: env.string('APP_CURRENCY', '{{APP_CURRENCY}}'),\n}))\n"

/** `template/config/database.ts`, verbatim. */
export const SKELETON_DATABASE_CONFIG =
  "// Database settings (Laravel's config/database.php), read from .env.\n//\n// `node strut migrate`, `db:seed` and the other database commands read the same DB_* keys from\n// .env directly, so this file and the CLI always agree. DB_CONNECTION is mysql, mariadb, pgsql\n// (postgres is accepted too) or sqlite. DB_URL, when set, wins over the separate keys.\n//\n// Why some keys are not in this file: the config tree is kept for every request, written to\n// bootstrap/cache by `node strut config:cache` and easy to dump while debugging. So the secrets\n// (DB_PASSWORD, DB_URL, DB_MIGRATION_URL, DB_MIGRATION_PASSWORD) are read from the environment\n// only when a connection opens, and the framework refuses `password` or `url` here. The owner\n// role for migrations (DB_MIGRATION_*), the timeouts and the production opt-outs\n// (DB_UNSAFE_NO_TLS, DB_UNSAFE_PRIVILEGED_ROLE) are read from .env too; .env.example explains each.\n//\n// Nothing here is checked at boot: a connection is checked when it is first used, and a missing\n// or wrong value then fails with an error naming the key to fix.\nimport { defineConfig } from '@strutvane/framework'\n\nconst CONNECTIONS = ['mysql', 'mariadb', 'pgsql', 'postgres', 'sqlite'] as const\n\nexport default defineConfig((env) => ({\n  /** The engine: mysql, mariadb, pgsql (postgres) or sqlite. */\n  default: env.oneOf('DB_CONNECTION', CONNECTIONS, '{{DB_CONNECTION}}'),\n  /** Server host (ignored for sqlite). */\n  host: env.string('DB_HOST', '127.0.0.1'),\n  /** Server port; empty means the engine's default (3306 or 5432). */\n  port: env.optional('DB_PORT'),\n  /** Database name, or the SQLite file relative to the project root. */\n  database: env.string('DB_DATABASE', 'database/database.sqlite'),\n  /** Login name (the password is read from DB_PASSWORD at connect time). */\n  username: env.string('DB_USERNAME', ''),\n  /** A Unix socket instead of host and port. */\n  socket: env.optional('DB_SOCKET'),\n  /**\n   * TLS: disable, prefer, require, verify-ca or verify-full. A server on this machine may use any\n   * mode; in production a server on another machine defaults to verify-full.\n   */\n  sslmode: env.optional('DB_SSLMODE'),\n  /** A CA certificate file for verify-ca / verify-full. */\n  ssl_ca: env.optional('DB_SSL_CA'),\n  /** The database `npm test` uses, so tests never touch your local data. */\n  test_database: env.optional('DB_TEST_DATABASE'),\n  /**\n   * More databases at once (decision #132). Each one reads its own DB_<NAME>_* keys from .env\n   * (DB_REPORTS_HOST, DB_REPORTS_DATABASE, ...; DB_<NAME>_DRIVER when the name is not an engine),\n   * and a value set here wins over .env (never a password or URL). Use it with\n   * `db.connection('reports')`, a model's `connection: 'reports'` option, or\n   * `node strut migrate --database=reports`. For example:\n   *\n   *   reports: { driver: 'pgsql' },\n   *   legacy: { driver: 'mysql', database: 'legacy_shop' },\n   */\n  connections: {},\n  migrations: {\n    /** Where applied migrations are recorded (Laravel's name). */\n    table: 'migrations',\n    /** How long `migrate` waits for another run's lock: 10s, 30000 (ms) or 2min; 0 = forever. */\n    lock_timeout: env.string('DB_MIGRATION_LOCK_TIMEOUT', '10s'),\n  },\n}))\n"

/** What `npm create strutvane` fills in. */
export interface SkeletonAnswers {
  readonly connection: 'sqlite' | 'pgsql' | 'mysql' | 'mariadb'
}

/** Write the two files into `root/config`, rendered like the installer renders them. */
export function writeSkeletonConfig(root: string, answers: SkeletonAnswers): void {
  const framework = JSON.stringify(import.meta.resolve('@strutvane/framework'))
  const render = (text: string): string =>
    text
      .replace("'@strutvane/framework'", framework)
      .replaceAll('{{DB_CONNECTION}}', answers.connection)
      .replaceAll('{{APP_NAME}}', 'Skeleton App')
      .replaceAll('{{APP_LOCALE}}', 'en')
      .replaceAll('{{APP_TIMEZONE}}', 'UTC')
      .replaceAll('{{APP_CURRENCY}}', 'USD')
  mkdirSync(join(root, 'config'), { recursive: true })
  writeFileSync(join(root, 'config', 'app.ts'), render(SKELETON_APP_CONFIG))
  writeFileSync(join(root, 'config', 'database.ts'), render(SKELETON_DATABASE_CONFIG))
}
