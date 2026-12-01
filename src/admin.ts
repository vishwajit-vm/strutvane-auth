/**
 * `@strutvane/auth/admin`: manage accounts, tenants and memberships from scripts that run outside
 * the HTTP server (seeders, the `sv auth:*` / `sv tenant:*` commands, one-off maintenance).
 *
 * ```ts
 * // database/seeders/demo.seeder.ts
 * import { openIdentityAdmin } from '@strutvane/auth/admin'
 * const idp = await openIdentityAdmin()                 // reads .env and config/ from the project
 * try {
 *   const acme = await idp.ensureTenant({ name: 'Acme', slug: 'acme', ownerEmail: 'olivia@acme.test' })
 *   await idp.setMember({ tenant: 'acme', email: 'vic@acme.test', role: 'viewer' })
 *   await create(DealFactory, 20, { tenantId: acme.tenantId })
 * } finally {
 *   await idp.close()
 * }
 * ```
 *
 * It builds the same engine as the app provider (see identity/app-identity.ts), so what it writes
 * is what the running app reads. Every `ensure*` call is idempotent: re-running a seeder never
 * duplicates accounts or tenants and never changes an existing password.
 *
 * Failure scenarios:
 * - the app keeps identity in memory (`session.driver` is not `database`, or no PostgreSQL): the
 *   writes would vanish with this process, so {@link openIdentityAdmin} refuses unless
 *   `allowMemory` is set (tests);
 * - an engine refusal (weak password, taken slug, unknown role…) throws {@link IdentityAdminError}
 *   carrying the stable code.
 *
 * @module
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { type PasswordCommandMessage, passwordMessage } from './command-messages.ts'
import type { AuthConfig } from './config.ts'
import { AuthError } from './engine/errors.ts'
import {
  type AppDatabaseSection,
  createAppIdentity,
  IdentitySetupError,
} from './identity/app-identity.ts'
import type {
  IdentityEngine,
  IdentityErrorCode,
  IdentityResult,
  IdentityUser,
  TenantInfo,
} from './identity/engine.ts'
import { engineConfigFrom } from './identity/engine-config.ts'
import { partitionRoles } from './policy/roles.ts'

export { IdentitySetupError } from './identity/app-identity.ts'

/** One field problem of an {@link IdentityAdminError} (`{ field: 'password', code: 'too_short' }`). */
export interface IdentityAdminIssue {
  readonly field: string
  readonly code: string
}

/** An engine refusal, with its stable code (and, for a refused password, the field issues). */
export class IdentityAdminError extends Error {
  override readonly name = 'IdentityAdminError'
  readonly code: IdentityErrorCode
  readonly issues: readonly IdentityAdminIssue[]
  constructor(
    code: IdentityErrorCode,
    message: string,
    issues: readonly IdentityAdminIssue[] = [],
  ) {
    super(`${message} (${code})`)
    this.code = code
    this.issues = Object.freeze([...issues])
  }
}

/** What {@link IdentityAdmin.setPassword} did: counts only, never a secret. */
export interface PasswordSetResult {
  readonly userId: string
  readonly email: string
  /** Sessions signed out (remembered ones included). */
  readonly sessionsRevoked: number
  /** Personal access tokens revoked. */
  readonly tokensRevoked: number
}

/** Password issue codes with a message of their own (anything else reads as `invalid`). */
const PASSWORD_ISSUES = new Set<string>([
  'required',
  'too_short',
  'too_long',
  'compromised',
  'check_unavailable',
])

/** The project settings auth needs, read from `.env` and `config/`. */
export interface AuthProject {
  readonly root: string
  readonly appUrl: string
  readonly auth: AuthConfig
  readonly database?: AppDatabaseSection | undefined
  /** `APP_ENV` (`config/app.ts` `env`, else the environment), lowercase; undefined when unset. */
  readonly environment?: string | undefined
  readonly migrationsDirectory: string
}

async function importDefault(file: string): Promise<unknown> {
  if (!existsSync(file)) return undefined
  const mod = (await import(pathToFileURL(file).href)) as { default?: unknown }
  return mod.default
}

/** The framework's `defineConfig((env) => ({ … }))` result: a definition, built at boot. */
interface ConfigDefinitionLike {
  readonly build: (env: never) => unknown
}

const isConfigDefinition = (value: unknown): value is ConfigDefinitionLike =>
  typeof value === 'object' &&
  value !== null &&
  typeof (value as { build?: unknown }).build === 'function'

/**
 * One `config/<name>.ts` file as the app sees it at boot. A plain object is used as it is. A
 * framework definition (`defineConfig((env) => …)`, what the skeleton ships) is built from the
 * environment with the framework's own `Env` reader, exactly as the app builds it; reading it as
 * a plain object would see no keys at all (so no database: the 2026-11-30 regression).
 *
 * `Env` never throws: it records every wrong or missing variable. Problems with the keys auth
 * relies on (`checked`; every key for `database`) fail closed with the keys named; others (a
 * missing `APP_KEY` in `config/app.ts` while copying migrations) are the app's to report.
 */
async function loadConfigFile(
  root: string,
  name: string,
  checked: (key: string) => boolean,
): Promise<unknown> {
  const value = await importDefault(join(root, 'config', `${name}.ts`))
  if (!isConfigDefinition(value)) return value
  const { Env } = await import('@strutvane/framework')
  const env = new Env(process.env)
  const built = (value.build as (env: InstanceType<typeof Env>) => unknown)(env)
  const problems = env.issues.filter((issue) => checked(issue.key))
  if (problems.length > 0)
    throw new IdentitySetupError(
      `config/${name}.ts: ${problems.map((p) => `${p.key} ${p.message}`).join('; ')}. Fix the values in .env (see .env.example).`,
    )
  return built
}

const APP_KEYS_READ = new Set(['APP_URL', 'APP_ENV'])

const text = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined

/**
 * Read a project's auth settings. `.env` is loaded first without overriding variables that are
 * already set (the same rule as the app runtime), then `config/app.ts`, `config/auth.ts` and
 * `config/database.ts`.
 */
export async function loadAuthProject(root: string = process.cwd()): Promise<AuthProject> {
  const envFile = join(root, '.env')
  if (existsSync(envFile)) process.loadEnvFile(envFile)
  const app = (await loadConfigFile(root, 'app', (key) => APP_KEYS_READ.has(key))) as
    | { url?: unknown; env?: unknown }
    | undefined
  const auth = ((await loadConfigFile(root, 'auth', () => true)) as AuthConfig | undefined) ?? {}
  const database = (await loadConfigFile(root, 'database', () => true)) as
    | (AppDatabaseSection & { migrations?: { directory?: string } })
    | undefined
  const environment = (text(app?.env) ?? text(process.env['APP_ENV']))?.toLowerCase()
  return {
    root,
    appUrl: text(app?.url) ?? 'http://localhost:3000',
    auth,
    database,
    environment,
    migrationsDirectory: join(root, database?.migrations?.directory ?? 'database/migrations'),
  }
}

/** Options for {@link openIdentityAdmin}. */
export interface IdentityAdminOptions {
  /** Project root. Default: the working directory (what `sv` and seeders run in). */
  readonly root?: string
  /** Allow an in-memory engine (tests only: nothing outlives the process). */
  readonly allowMemory?: boolean
}

/** What {@link openIdentityAdmin} returns. */
export interface IdentityAdmin {
  readonly engine: IdentityEngine
  readonly driver: 'database' | 'memory'
  /** The account with this email, created (with `password`) when it does not exist yet. */
  ensureUser(input: {
    readonly email: string
    readonly name: string
    readonly password: string
  }): Promise<IdentityUser>
  /** The tenant with this slug, created with `ownerEmail`'s account as owner when missing. */
  ensureTenant(input: {
    readonly name: string
    readonly slug: string
    readonly ownerEmail: string
  }): Promise<TenantInfo>
  /** Give an existing account a role in a tenant (slug or id); replaces a previous role. */
  setMember(input: {
    readonly tenant: string
    readonly email: string
    readonly role: string
  }): Promise<void>
  /**
   * Set the password of an existing account (`node strut auth:user:password`), with the sign-up
   * password rules. Signs out every session and revokes every personal access token of the
   * account; passkeys and the authenticator app stay. Unknown email or a refused password: an
   * {@link IdentityAdminError} (`validation_failed`, the message says how to fix it, `issues`
   * names the password problem) and nothing changes. Native engine only.
   *
   * @example
   * ```ts
   * await idp.setPassword({ email: 'admin@acme.test', password: process.env.ADMIN_PASSWORD ?? '' })
   * ```
   */
  setPassword(input: {
    readonly email: string
    readonly password: string
  }): Promise<PasswordSetResult>
  close(): Promise<void>
}

const unwrap = <T>(result: IdentityResult<T>, what: string): T => {
  if (!result.ok) throw new IdentityAdminError(result.error.code, what)
  return result.value
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Open the project's identity store for administration. Always `close()` it. */
export async function openIdentityAdmin(
  options: IdentityAdminOptions = {},
): Promise<IdentityAdmin> {
  const project = await loadAuthProject(options.root)
  const warnings: string[] = []
  const identity = await createAppIdentity({
    auth: project.auth,
    appUrl: project.appUrl,
    root: project.root,
    // Seeders manage tenants, so teams are on here whatever config/tenancy.ts says.
    engineConfig: engineConfigFrom(project.auth, { tenancy: true }),
    database: project.database,
    environment: project.environment,
    logger: {
      warn: (message: string) => {
        warnings.push(message)
      },
      error: () => undefined,
    },
    deliverPasswordReset: async () => undefined,
  })
  if (identity.driver === 'memory' && options.allowMemory !== true) {
    await identity.close()
    throw new IdentitySetupError(
      `This app keeps accounts in memory, so changes made here would be lost. Configure PostgreSQL or SQLite in config/database.ts (and keep session.driver unset or "database").${warnings.length ? ` (${warnings.join('; ')})` : ''}`,
    )
  }
  const engine = identity.engine
  const userByEmail = async (email: string): Promise<IdentityUser> => {
    const found = unwrap(await engine.findUserAsSystem({ email }), `looking up ${email}`)
    if (!found) throw new IdentityAdminError('validation_failed', `no account with email ${email}`)
    return found
  }
  const tenantOf = async (tenant: string): Promise<string> => {
    if (UUID.test(tenant)) return tenant.toLowerCase()
    const found = unwrap(await engine.findTenantAsSystem({ slug: tenant }), `looking up ${tenant}`)
    if (!found) throw new IdentityAdminError('validation_failed', `no tenant with slug ${tenant}`)
    return found.tenantId
  }
  return {
    engine,
    driver: identity.driver,
    async ensureUser(input) {
      const found = unwrap(await engine.findUserAsSystem({ email: input.email }), 'lookup')
      if (found) return found
      return unwrap(await engine.createUserAsSystem(input), `creating ${input.email}`)
    },
    async ensureTenant(input) {
      const found = unwrap(await engine.findTenantAsSystem({ slug: input.slug }), 'lookup')
      if (found) return found
      const owner = await userByEmail(input.ownerEmail)
      const created = unwrap(
        await engine.createTenantAsSystem({
          name: input.name,
          slug: input.slug,
          ownerUserId: owner.id,
        }),
        `creating tenant ${input.slug}`,
      )
      return { tenantId: created.tenantId, name: created.name, slug: created.slug }
    },
    async setMember(input) {
      // Tenant roles only: a platform role (no scope, or 'global') is never given inside a tenant.
      const roles = project.auth.roles
        ? partitionRoles(project.auth.roles).tenant
        : ['owner', 'member', 'viewer']
      if (!roles.includes(input.role))
        throw new IdentityAdminError(
          'validation_failed',
          `role "${input.role}" is not a tenant role in config/auth.ts (tenant roles: ${roles.join(', ')}; give a role scope: 'tenant' to use it in tenants)`,
        )
      const tenantId = await tenantOf(input.tenant)
      const user = await userByEmail(input.email)
      unwrap(
        await engine.addMemberAsSystem({ tenantId, userId: user.id, role: input.role }),
        `adding ${input.email} to ${input.tenant} as ${input.role}`,
      )
    },
    async setPassword(input) {
      const native = identity.native
      if (!native) throw new IdentitySetupError(passwordMessage('native_only'))
      const user = await native.auth.system.findUserByEmail(input.email)
      if (!user)
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('not_found', { email: input.email }),
        )
      let outcome: Awaited<ReturnType<typeof native.auth.system.setPassword>>
      try {
        outcome = await native.auth.system.setPassword({
          userId: user.id,
          password: input.password,
        })
      } catch (error) {
        if (
          error instanceof AuthError &&
          (error.code === 'weak_password' || error.code === 'validation_failed')
        ) {
          const issues = error.issues.map((i) => ({ field: i.field, code: i.code }))
          const first = issues.find((i) => PASSWORD_ISSUES.has(i.code))?.code ?? 'invalid'
          const { min, max } = native.auth.config.passwords
          throw new IdentityAdminError(
            'validation_failed',
            passwordMessage(first as PasswordCommandMessage, { min, max }),
            issues,
          )
        }
        throw error
      }
      // Deleted between the lookup and the write: the same answer as an unknown email.
      if (outcome.status === 'not-found')
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('not_found', { email: input.email }),
        )
      // The owner's "password changed" mail is queued in the background: let it go out first.
      await native.auth.idle()
      return Object.freeze({
        userId: user.id,
        email: user.email,
        sessionsRevoked: outcome.removed.sessions,
        tokensRevoked: outcome.removed.personalAccessTokens.length,
      })
    },
    close: () => identity.close(),
  }
}
