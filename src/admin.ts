/**
 * `@strutvane/auth/admin`: manage accounts, tenants and memberships from scripts that run outside
 * the HTTP server (seeders, the `node strut auth:*` / `node strut tenant:*` commands, one-off maintenance).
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
import { IdentityAdminError } from './admin-error.ts'
import { type PasswordCommandMessage, passwordMessage } from './command-messages.ts'
import type { AuthConfig } from './config.ts'
import { AuthError } from './engine/errors.ts'
import type { AuthEventSink } from './engine/ports/events.ts'
import type { AuthMailer } from './engine/ports/mailer.ts'
import type { CredentialImpact, WaysIn } from './engine/ports/store.ts'
import { isMissingTokenTeamColumn } from './engine/store/columns.ts'
import { isMissingMembershipColumn } from './engine/store/membership-id.ts'
import { appDatabaseSettings } from './identity/app-database.ts'
import {
  type AppDatabaseSection,
  createAppIdentity,
  IdentitySetupError,
} from './identity/app-identity.ts'
import type { IdentityEngine, IdentityResult, IdentityUser, TenantInfo } from './identity/engine.ts'
import { engineConfigFrom, resolveFeatures } from './identity/engine-config.ts'
import { partitionRoles } from './policy/roles.ts'
import { createRecoveryAdmin, type RecoveryAdmin } from './recovery-admin.ts'
import { tenancyOn, tenancySettings } from './tenancy-settings.ts'

export { IdentityAdminError, type IdentityAdminIssue } from './admin-error.ts'
export { IdentitySetupError } from './identity/app-identity.ts'

/** What {@link IdentityAdmin.setPassword} did: counts only, never a secret. */
export interface PasswordSetResult {
  readonly userId: string
  readonly email: string
  /** Sessions signed out (remembered ones included). */
  readonly sessionsRevoked: number
  /** Personal access tokens revoked. */
  readonly tokensRevoked: number
}

/** What {@link IdentityAdmin.createUser} made: never a secret. */
export interface UserCreateResult {
  readonly id: string
  readonly email: string
  readonly name: string
  /** The global roles the account holds now (sorted). */
  readonly roles: readonly string[]
  /** Whether the address was marked as confirmed. */
  readonly verified: boolean
  /** Whether the app has email verification on: an unconfirmed account cannot sign in then. */
  readonly emailVerification: boolean
  /** The app's global roles (config/auth.ts), so a caller can say which ones exist. */
  readonly availableRoles: readonly string[]
  /** Whether the account belongs to a team now (a personal team with `teams.personal`). */
  readonly inTeam: boolean
}

/** A personal access token as an operator sees it (never its digest). */
export interface AdminTokenView {
  readonly id: string
  readonly name: string
  readonly abilities: readonly string[]
  /** Epoch milliseconds. */
  readonly createdAt: number
  readonly lastUsedAt: number | null
  readonly expiresAt: number | null
  /** The one team the token may act in, or `null`: no team (B-19). */
  readonly teamId: string | null
}

/** What {@link IdentityAdmin.createToken} made. `plainText` is shown once and stored nowhere. */
export interface AdminTokenCreated {
  readonly userId: string
  readonly email: string
  readonly token: AdminTokenView
  /** The secret itself: print it once, never log it. */
  readonly plainText: string
  /** Whether the app has teams on. */
  readonly teams: boolean
  /** The team the token is bound to (it reaches that team's data only), or `null`. */
  readonly team: { readonly id: string; readonly slug: string | null; readonly name: string } | null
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

/**
 * One more `config/<name>.ts` of the project, built the way the app builds it (a plain object as
 * it is, a `defineConfig` definition from the environment), with `.env` loaded first. Problems in
 * the environment are left to the app to report; `undefined` when the file doesn't exist. Used by
 * `auth:recover` for `config/logging.ts` (its audit record goes to the app's log channels).
 *
 * @example
 * const logging = await loadAppConfig('/srv/acme', 'logging')
 */
export async function loadAppConfig(root: string, name: string): Promise<unknown> {
  const envFile = join(root, '.env')
  if (existsSync(envFile)) process.loadEnvFile(envFile)
  return loadConfigFile(root, name, () => false)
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
  /** Project root. Default: the working directory (what `node strut` and seeders run in). */
  readonly root?: string
  /** Allow an in-memory engine (tests only: nothing outlives the process). */
  readonly allowMemory?: boolean
  /**
   * The app's mailer (`identityPorts` / `bootAppPorts` in `identity/app-ports.ts`). With it, a
   * password set or a recovery here mails the owner as the app would; `close()` waits for the
   * mail. Without it (a seeder), nobody is mailed.
   */
  readonly mailer?: AuthMailer
  /** The app's event sink: the engine's events (revocations included) reach its listeners. */
  readonly events?: AuthEventSink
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
  /**
   * Create an account that can sign in straight away when the operator says so
   * (`node strut auth:user:create`): global `roles` from config/auth.ts and `verified` (the
   * address counts as confirmed, so email verification does not hold the first sign-in). Unlike
   * {@link ensureUser} it refuses an email that already has an account (`email_unavailable`), and
   * the sign-up password rules apply (the common-password check included). Everything is checked
   * before anything is written. Native engine only when `roles` or `verified` are given.
   *
   * @example
   * ```ts
   * await idp.createUser({ email: 'ada@acme.test', name: 'Ada', password, roles: ['admin'], verified: true })
   * ```
   */
  createUser(input: {
    readonly email: string
    readonly name: string
    readonly password: string
    readonly roles?: readonly string[]
    readonly verified?: boolean
  }): Promise<UserCreateResult>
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
  /**
   * Create a personal access token for an existing account (`node strut auth:token:create`,
   * B-16): the operator's way to get a first token without signing in over HTTP. The settings
   * route's rules apply (name, abilities within `tokens.abilities`, expiry within
   * `tokens.maxExpiryDays`); `plainText` is returned once and stored nowhere. Unknown email, API
   * tokens off or a refused value: an {@link IdentityAdminError} whose message says how to fix it,
   * and nothing is written. Native engine only.
   *
   * `team` (a team's slug or id) binds the token to that one team, which the account must belong
   * to now: only a bound token reaches team data (B-19), and only that team's, while the account
   * stays a member. Without `team` the token reaches no team, as every token made before 0.5.3.
   *
   * @example
   * ```ts
   * const { plainText } = await idp.createToken({ email: 'ci@acme.test', name: 'CI', abilities: ['invoice.view'] })
   * const forAcme = await idp.createToken({ email: 'ci@acme.test', name: 'Acme sync', team: 'acme' })
   * ```
   */
  createToken(input: {
    readonly email: string
    readonly name: string
    readonly abilities?: readonly string[]
    readonly expiresInDays?: number
    readonly team?: string
  }): Promise<AdminTokenCreated>
  /**
   * An account's personal access tokens (never a secret). Native engine only.
   *
   * @example
   * const tokens = await idp.listTokens({ email: 'ci@acme.test' })
   */
  listTokens(input: { readonly email: string }): Promise<readonly AdminTokenView[]>
  /**
   * Revoke one of an account's tokens; it stops working at once. An id that is not one of THIS
   * account's tokens is refused like an unknown one. Native engine only.
   *
   * @example
   * await idp.revokeToken({ email: 'ci@acme.test', id: tokenId })
   */
  revokeToken(input: { readonly email: string; readonly id: string }): Promise<void>
  /**
   * Counts of what turning sign-in features off would affect (`node strut auth:kit`, RFC-0030
   * §2.2): numbers only. `undefined` when this identity cannot count (the deprecated Better Auth
   * adapter, or a store without `credentialImpact`): refuse the downgrade then.
   *
   * @example
   * await idp.kitImpact({ before, after }) // { twoFactorUsers: 2, passkeyUsers: 1, … }
   */
  kitImpact(input: {
    readonly before: WaysIn
    readonly after: WaysIn
  }): Promise<CredentialImpact | undefined>
  /**
   * Revoke every personal access token (each emits `token.revoked`). Resolves to the number
   * revoked, or `undefined` when this identity cannot list them. Native engine only.
   *
   * @example
   * await idp.revokeAllTokens() // 3
   */
  revokeAllTokens(): Promise<number | undefined>
  /**
   * The database this admin changes, without secrets, and `APP_ENV` (`production` when unset), for
   * a command to name before it asks to confirm a change (`auth:kit`, `auth:recover`).
   *
   * @example
   * await idp.target() // { database: 'sqlite database/database.sqlite', environment: 'local' }
   */
  target(): Promise<{ readonly database: string; readonly environment: string }>
  /**
   * The account-recovery operations (`node strut auth:recover`, RFC-0030 §5): list admins and
   * team owners, look at an account, reset its second factors, sign it out everywhere. The
   * database it changes is named in `target` (no secrets), for the operator to confirm. Native
   * engine only.
   *
   * @example
   * ```ts
   * const recovery = await idp.recovery()
   * const admins = await recovery.listAdmins()
   * ```
   */
  recovery(): Promise<RecoveryAdmin>
  close(): Promise<void>
}

const unwrap = <T>(result: IdentityResult<T>, what: string): T => {
  if (!result.ok) throw new IdentityAdminError(result.error.code, what)
  return result.value
}

/**
 * An engine refusal of a password (or another field) as an {@link IdentityAdminError} whose
 * message says how to fix it; anything else is returned unchanged, to be rethrown.
 */
function refusedPassword(
  error: unknown,
  limits: { readonly min: number; readonly max: number },
): unknown {
  if (
    !(error instanceof AuthError) ||
    (error.code !== 'weak_password' && error.code !== 'validation_failed')
  )
    return error
  const issues = error.issues.map((i) => ({ field: i.field, code: i.code }))
  const first = issues.find((i) => PASSWORD_ISSUES.has(i.code))?.code
  const other = issues.find((i) => i.field !== 'password')
  if (first === undefined && other !== undefined)
    return new IdentityAdminError(
      'validation_failed',
      passwordMessage('field_invalid', { field: other.field }),
      issues,
    )
  return new IdentityAdminError(
    'validation_failed',
    passwordMessage((first ?? 'invalid') as PasswordCommandMessage, {
      min: limits.min,
      max: limits.max,
    }),
    issues,
  )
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
    ...(options.mailer ? { mailer: options.mailer } : {}),
    ...(options.events ? { events: options.events } : {}),
  })
  if (identity.driver === 'memory' && options.allowMemory !== true) {
    await identity.close()
    throw new IdentitySetupError(
      `This app keeps accounts in memory, so changes made here would be lost. Configure the database in config/database.ts and .env (MySQL, MariaDB, PostgreSQL or SQLite), and keep session.driver unset or "database".${warnings.length ? ` (${warnings.join('; ')})` : ''}`,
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
  /** The database and `APP_ENV` a change goes to, named before a command asks to confirm. */
  const whereTo = async () =>
    Object.freeze({
      database: await describeTarget(project, identity.driver),
      environment: project.environment ?? 'production',
    })
  return {
    engine,
    driver: identity.driver,
    async ensureUser(input) {
      const found = unwrap(await engine.findUserAsSystem({ email: input.email }), 'lookup')
      if (found) return found
      return unwrap(await engine.createUserAsSystem(input), `creating ${input.email}`)
    },
    async createUser(input) {
      const native = identity.native
      const wantsMore = (input.roles?.length ?? 0) > 0 || input.verified === true
      if (!native) {
        if (wantsMore) throw new IdentitySetupError(passwordMessage('create_native_only'))
        const found = unwrap(await engine.findUserAsSystem({ email: input.email }), 'lookup')
        if (found)
          throw new IdentityAdminError(
            'email_unavailable',
            passwordMessage('create_taken', { email: input.email }),
          )
        const user = unwrap(await engine.createUserAsSystem(input), `creating ${input.email}`)
        return Object.freeze({
          id: user.id,
          email: user.email,
          name: input.name,
          roles: Object.freeze([]),
          verified: false,
          emailVerification: false,
          availableRoles: Object.freeze([]),
          inTeam: false,
        })
      }
      const config = native.auth.config
      const unknown = (input.roles ?? []).filter((role) => !config.roles.includes(role))
      if (unknown.length > 0)
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('create_unknown_role', {
            role: unknown.join(', '),
            roles: config.roles.join(', ') || '(none)',
          }),
          [{ field: 'roles', code: 'invalid' }],
        )
      if (await native.auth.system.findUserByEmail(input.email))
        throw new IdentityAdminError(
          'email_unavailable',
          passwordMessage('create_taken', { email: input.email }),
        )
      let created: Awaited<ReturnType<typeof native.auth.system.createUser>>
      try {
        created = await native.auth.system.createUser({
          email: input.email,
          name: input.name,
          password: input.password,
          ...(input.roles && input.roles.length > 0 ? { roles: input.roles } : {}),
          verified: input.verified === true,
        })
      } catch (error) {
        if (error instanceof AuthError && error.code === 'email_taken')
          throw new IdentityAdminError(
            'email_unavailable',
            passwordMessage('create_taken', { email: input.email }),
          )
        throw refusedPassword(error, config.passwords)
      }
      return Object.freeze({
        id: created.id,
        email: created.email,
        name: created.name,
        roles: Object.freeze([...(await native.auth.system.rolesOf(created.id))]),
        verified: created.emailVerifiedAt !== null,
        emailVerification: config.features.emailVerification,
        availableRoles: Object.freeze([...config.roles]),
        inTeam: created.currentTeamId !== null,
      })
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
        throw refusedPassword(error, native.auth.config.passwords)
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
    async createToken(input) {
      const { native, user } = await tokenOwner(input.email)
      const config = native.auth.config
      let team: {
        readonly id: string
        readonly slug: string | null
        readonly name: string
      } | null = null
      if (input.team !== undefined) {
        if (!config.features.teams)
          throw new IdentityAdminError('validation_failed', passwordMessage('token_team_teams_off'))
        const ref = input.team.trim()
        const found = UUID.test(ref)
          ? await native.auth.system.findTeam(ref.toLowerCase())
          : await native.auth.system.findTeamBySlug(ref)
        // The same refusal for an unknown team and one the account is not in (checked below).
        team = found ? { id: found.id, slug: found.slug, name: found.name } : null
        if (team === null)
          throw new IdentityAdminError(
            'validation_failed',
            passwordMessage('token_team_not_member', { email: user.email, team: ref }),
          )
      }
      try {
        const created = await native.auth.system.createToken({
          userId: user.id,
          name: input.name,
          ...(input.abilities !== undefined && input.abilities.length > 0
            ? { abilities: input.abilities }
            : {}),
          ...(input.expiresInDays !== undefined ? { expiresInDays: input.expiresInDays } : {}),
          ...(team !== null ? { teamId: team.id } : {}),
        })
        return Object.freeze({
          userId: user.id,
          email: user.email,
          token: Object.freeze({ ...created.token }),
          plainText: created.plainText,
          teams: config.features.teams,
          team: team === null ? null : Object.freeze(team),
        })
      } catch (error) {
        if (team !== null && (isMissingTokenTeamColumn(error) || isMissingMembershipColumn(error)))
          throw new IdentityAdminError('validation_failed', passwordMessage('token_team_migration'))
        throw refusedToken(error, config, { email: user.email, team: input.team ?? '' })
      }
    },
    async listTokens(input) {
      const { native, user } = await tokenOwner(input.email)
      try {
        return Object.freeze(
          (await native.auth.system.listTokens(user.id)).map((t) => Object.freeze({ ...t })),
        )
      } catch (error) {
        throw refusedToken(error, native.auth.config)
      }
    },
    async revokeToken(input) {
      const { native, user } = await tokenOwner(input.email)
      let revoked: boolean
      try {
        revoked = await native.auth.system.revokeToken({ userId: user.id, tokenId: input.id })
      } catch (error) {
        throw refusedToken(error, native.auth.config)
      }
      if (!revoked)
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('token_not_found', { email: user.email, id: input.id }),
        )
    },
    async kitImpact(input) {
      return identity.native?.auth.kitSwitch.impact(input)
    },
    async revokeAllTokens() {
      return identity.native?.auth.kitSwitch.revokeAllTokens()
    },
    target: whereTo,
    async recovery() {
      const native = identity.native
      if (!native) throw new IdentitySetupError(passwordMessage('recover_native_only'))
      const where = await whereTo()
      return createRecoveryAdmin(native, {
        target: where.database,
        environment: where.environment,
        // The admin engine has teams on for seeders; recovery follows the app's own switch, as
        // the team commands do (N-17).
        teams: resolveFeatures(project.auth, {
          tenancy: tenancyOn(await tenancySettings(undefined, project.root)),
        }).teams,
        // The owner is mailed only when the caller handed over the app's mailer.
        notifies: options.mailer !== undefined,
      })
    },
    async close() {
      // Mail goes out in the background: let it finish before the process may exit.
      await identity.native?.auth.idle()
      await identity.close()
    },
  }

  /** The native engine and the account a token command is about (refused before any write). */
  async function tokenOwner(email: string) {
    const native = identity.native
    if (!native) throw new IdentitySetupError(passwordMessage('token_native_only'))
    if (!native.auth.config.features.apiTokens)
      throw new IdentityAdminError('validation_failed', passwordMessage('tokens_off'))
    const user = await native.auth.system.findUserByEmail(email)
    if (!user)
      throw new IdentityAdminError('validation_failed', passwordMessage('not_found', { email }))
    return { native, user }
  }
}

/**
 * The database an admin operation changes, without secrets (the framework's `describeDatabase`:
 * engine, user, host, port, database, TLS), so `auth:recover` and `auth:kit` can name it before
 * they ask to confirm. A setting that can't be described says so instead of failing the command.
 */
async function describeTarget(
  project: AuthProject,
  driver: 'database' | 'memory',
): Promise<string> {
  if (driver === 'memory' || !project.database) return 'memory (nothing is kept)'
  try {
    const settings = await appDatabaseSettings(project.database, {
      root: project.root,
      environment: project.environment,
    })
    const { describeDatabase } = await import('@strutvane/framework/database')
    // A query string or fragment can carry a password (`DB_URL=postgres://app@db/acme?password=…`,
    // which drivers accept); this line is printed, so it never shows either.
    return describeDatabase(settings).replace(/[?#]\S*/g, '')
  } catch {
    return 'the database in config/database.ts'
  }
}

/** An engine refusal of a token request as an {@link IdentityAdminError} that says how to fix it. */
function refusedToken(
  error: unknown,
  config: {
    readonly tokens: { readonly abilities: readonly string[]; readonly maxExpiryMs: number }
  },
  about: { readonly email: string; readonly team: string } = { email: '', team: '' },
): unknown {
  if (!(error instanceof AuthError)) return error
  if (error.code === 'not_found')
    return new IdentityAdminError('validation_failed', passwordMessage('tokens_off'))
  if (error.code !== 'validation_failed') return error
  const issues = error.issues.map((i) => ({ field: i.field, code: i.code }))
  const field = issues[0]?.field
  const message =
    field === 'team' && issues[0]?.code === 'membership_id_missing'
      ? passwordMessage('token_team_migration')
      : field === 'team'
        ? passwordMessage('token_team_not_member', about)
        : field === 'name'
          ? passwordMessage('token_invalid_name')
          : field === 'expiresInDays'
            ? passwordMessage('token_invalid_expiry', {
                max: Math.floor(config.tokens.maxExpiryMs / 86_400_000),
              })
            : passwordMessage('token_invalid_abilities', {
                allowed: config.tokens.abilities.join(', '),
              })
  return new IdentityAdminError('validation_failed', message, issues)
}
