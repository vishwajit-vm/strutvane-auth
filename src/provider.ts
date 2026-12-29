/**
 * `@strutvane/auth/provider`: the provider `strutvane.config.ts` registers in a Strutvane app.
 *
 * It connects auth to the app only through core (integration map: container tokens + hooks):
 * - binds `PermissionProviderToken` to a provider built from `app/policies/*.policy.ts` plus the
 *   role map of `config/auth.ts` (`roles`, `wildcardExclude`, `newModelDefaults`; see
 *   `compileRoleMap`): `(policy allows OR role grants) AND NOT policy denies`. Deny-by-default:
 *   without roles, an action no policy rule allows is refused;
 * - on `http.onRequest` (handler `auth.identity`), resolves the actor (and tenant, with
 *   tenancy on) for every request, and answers the auth endpoints itself:
 *   `POST {api}/auth/sign-up`, `POST {api}/auth/sign-in`, `POST {api}/auth/sign-out`,
 *   `GET {api}/auth/me`, `GET {api}/auth/features` (public booleans for ui, RFC-0030 §3.3), and for tenancy `POST|GET {api}/auth/tenants` and
 *   `POST {api}/auth/switch-tenant` (members only; the creator becomes `owner`);
 * - enforces policy field rules: `resource.serialize` drops fields the actor may not read and
 *   `resource.beforeWrite` refuses writes to fields the actor may not write (see field-rules.ts).
 *
 * Identity: Strutvane's own engine (ADR-0023) on the app's database: PostgreSQL (on the
 * framework's `Database` when it is bound) or SQLite, with the tables from the shipped migration
 * (`migrate`); in memory with `session.driver: 'memory'` (development and tests). The deprecated
 * Better Auth adapter runs only with `identity: 'better-auth'`. See identity/app-identity.ts.
 *
 * Besides the v1 endpoints below, the engine's own routes (Fortify's names: `POST /login`,
 * `/register`, `/forgot-password`, `/reset-password`, `/two-factor-challenge`, `/user/…` for
 * sessions, two-factor, passkeys and API tokens, `/teams/…`, `/impersonate/…`) are served under
 * the same `{api}/auth` prefix, each only while its feature is on (`config/auth.ts` `features`).
 *
 * One source for cookie names (CONSISTENCY #105): in `register()` the provider binds
 * `SessionCookieToken` from `config/session.ts` `cookie` and the app URL, the engine names its
 * session cookie from the same value, and the framework's CSRF check reads the token; boot fails
 * if anything bound a different name first.
 *
 * Domain events: every auth event is published on the framework event bus as `auth.*` or
 * `tenant.*` (integration map §5; see events.ts). Mail goes to the mailer bound under
 * `AuthMailerToken`; without one, mails are dropped with a warning (never with their links).
 * On boot it makes sure the `seedAdmin` account from `config/auth.ts` exists (created once,
 * never overwritten), so there is always a way in. The role is bound to that account's id (never
 * to the email), and boot fails if the account cannot be found or created. New sign-ups get
 * `defaultRoles` (none unless configured).
 *
 * With tenancy, a tenant's owners manage its members: `GET {api}/auth/tenants/:id/members` (the
 * roster), `POST {api}/auth/tenants/:id/members` (`{ email, role }`: mails an invitation the
 * invitee accepts with `POST {api}/auth/team-invitations/accept`; 202 with the same body for every
 * address) and `DELETE {api}/auth/tenants/:id/members/:userId` (the last owner cannot be removed).
 * A member's role changes with `PUT {api}/auth/teams/:id/members/:userId`.
 *
 * Request hardening on the auth endpoints:
 * - state-changing endpoints (`POST`) refuse cross-site requests (`Sec-Fetch-Site: cross-site`, or
 *   an `Origin` other than the app URL, the request's own origin or `auth.trustedOrigins`). The
 *   framework's CSRF check runs first: a request with the session cookie also needs the CSRF
 *   token and, since framework 0.5, an `Origin` the framework trusts (`validateCsrfTokens`);
 * - JSON bodies must be sent as `application/json` and are read as a stream, aborted past 16 KiB;
 * - the socket peer address from the hook payload (`clientAddress`) keys the per-IP rate limits;
 * - with tenancy on, the `X-Tenant-Id` header is honoured only for tenant-less service actors, and
 *   anonymous requests are never scoped to a tenant.
 *
 * @module
 */
import {
  DatabaseConnectionToken,
  DatabaseToken,
  SessionCookieToken,
  sessionCookieName,
  XSRF_COOKIE,
} from '@strutvane/framework'
import { type Actor, HTTP_HOOKS, type HttpRequestHookPayload } from '@strutvane/framework/contracts'
import {
  type Application,
  defineProvider,
  ErrorRegistryToken,
  HooksToken,
  LoggerToken,
  MessagesToken,
  PermissionProviderToken,
  type Provider,
  StrutvaneError,
  UnauthenticatedError,
} from '@strutvane/framework/core'
import { assertAuthConfigLoaded, projectRoot, tenancySettings } from './app-config.ts'
import type { AuthConfig } from './config.ts'
import { createAuthHandler } from './engine/http/routes.ts'
import { AUTH_ERRORS } from './errors.ts'
import { featuresReport } from './features-report.ts'
import { registerFieldRules } from './field-rules.ts'
import { isBearerRequest } from './http/bearer.ts'
import { resolveClientIp, trustedProxies } from './http/client-ip.ts'
import { createProblemRenderer, hookRequestId, problemInstance } from './http/problem.ts'
import { attachRequestMeta } from './http/request-meta.ts'
import { DATABASE_ENV_KEYS, type EnvRecord } from './identity/app-database.ts'
import {
  type AppDatabaseSection,
  type AppIdentity,
  createAppIdentity,
} from './identity/app-identity.ts'
import { identityPorts } from './identity/app-ports.ts'
import type { IdentityEngine, IdentityResult } from './identity/engine.ts'
import { engineConfigFrom, resolveFeatures, resolveScreens } from './identity/engine-config.ts'
import type { NativeIdentityEngine } from './identity/native.ts'
import { authenticateRequest } from './middleware/core.ts'
import { loadPolicies } from './policy/discover.ts'
import { createPermissionProvider, type StrutvanePermissionProvider } from './policy/provider.ts'
import { compileRoleMap, partitionRoles } from './policy/roles.ts'
import { appResourceCatalog, generatedResourcesOptIn } from './resource-catalog.ts'
import { readResourceFields } from './resource-fields.ts'
import {
  headerResolver,
  sessionResolver,
  tenantHeaderName,
  tokenTeamResolver,
} from './tenancy/resolver.ts'
import { tokenAbilitiesOf } from './token-abilities.ts'
import { registerUserDeletion } from './user-deletion.ts'

/**
 * `config/auth.ts`, as the provider reads it (the full shape is {@link AuthConfig}; write it with
 * `defineAuthConfig`).
 */
export type AppAuthConfig = AuthConfig

/** `config/tenancy.ts`. */
export interface AppTenancyConfig {
  readonly enabled?: boolean
  readonly strategy?: 'shared' | 'schema' | 'database'
  readonly resolve?: string
  /**
   * The header trusted internal callers name a tenant in, and personal access tokens name their
   * team in. Default `X-Tenant-Id`. One value for both, so they can never read different headers.
   */
  readonly header?: string
}

const MAX_BODY_BYTES = 16 * 1024

const section = <T>(app: Application, name: string): T | undefined =>
  (app.settings as Readonly<Record<string, unknown>>)[name] as T | undefined

/** `config/app.ts` `env` (APP_ENV), when the app sets one. */
const envName = (value: unknown): string | undefined =>
  typeof value === 'string' && value.trim() !== '' ? value : undefined

/** `app.environment` of the framework's `Application` (APP_ENV, resolved), when it has one. */
const appEnvironment = (app: Application): string | undefined =>
  envName((app as { readonly environment?: unknown }).environment)

/**
 * The environment the framework's `Application` booted with: the process environment with `.env`
 * under it, read through its public `app.env(name)`. The framework does not copy `.env` into
 * `process.env`, so reading `DB_PASSWORD` from `process.env` alone misses it (acceptance N-02).
 * `undefined` for a bare core app without `env()` (then `process.env` is used, as before).
 */
function frameworkEnv(app: Application): EnvRecord | undefined {
  const read = (app as { readonly env?: unknown }).env
  if (typeof read !== 'function') return undefined
  const out: Record<string, string | undefined> = { ...process.env }
  for (const key of DATABASE_ENV_KEYS) {
    const value: unknown = Reflect.apply(read, app, [key])
    if (typeof value === 'string') out[key] = value
  }
  return out
}

/**
 * Where the API lives: `config/api.ts` `prefix` + an optional `version` segment. By default that is
 * `/api`, exactly like Laravel and like the framework's own routing default (`withRouting`
 * `apiPrefix ?? '/api'`), so auth answers under `/api/auth` (decision of 2026-12-02: no `/v1`
 * unless the app asks for one). An app that versions its API says so in `config/api.ts`, either in
 * the prefix (`prefix: '/api/v1'`) or as `version: 'v1'`; nothing is ever added behind its back.
 *
 * @example
 * apiBase(undefined) // '/api'
 * apiBase({ prefix: '/api' }) // '/api'
 * apiBase({ prefix: '/api/v1' }) // '/api/v1'
 * apiBase({ prefix: '/api', version: 'v1' }) // '/api/v1'
 */
export function apiBase(api: { prefix?: string; version?: string } | undefined): string {
  const prefix = (api?.prefix ?? '/api').replace(/\/+$/, '')
  const version = (api?.version ?? '').replace(/^\/+|\/+$/g, '')
  return `/${prefix}/${version}`.replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1')
}

export { loadPolicies } from './policy/discover.ts'

/** The peer address of an in-process request in the testing environment (no socket). */
const TEST_PEER_ADDRESS = '127.0.0.1'

const tooLarge = () => new StrutvaneError('payload_too_large', { status: 413 })
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const MEMBERS = /^\/tenants\/([^/]+)\/members(?:\/([^/]+))?$/
/** v1 tenant roles of the deprecated Better Auth adapter (its creator role is `owner`). */
const BETTER_AUTH_TENANT_ROLES = ['owner', 'member', 'viewer'] as const
/** Routes that exist only with tenancy on (`config/tenancy.ts` `enabled: true`). */
const TENANT_ROUTES: ReadonlySet<string> = new Set([
  'POST /tenants',
  'GET /tenants',
  'POST /switch-tenant',
])

/**
 * Read a request body of at most 16 KiB, counting bytes as they stream in and aborting the stream
 * as soon as the limit is passed (the framework body limit doesn't cover hook answers, and
 * `request.text()` would buffer an unbounded chunked body first).
 */
async function readBody(request: Request): Promise<string> {
  const declared = request.headers.get('content-length')
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) throw tooLarge()
  if (!request.body) return ''
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => undefined)
        throw tooLarge()
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const bytes = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw new StrutvaneError('malformed_request', { status: 400 })
  }
}

/**
 * Read a JSON object body. The content type must be `application/json`: a cross-site HTML form can
 * only send `text/plain`, `multipart/form-data` or `application/x-www-form-urlencoded` without a
 * CORS preflight, so this also closes the "form posts JSON as text/plain" route.
 */
async function readJson(request: Request): Promise<Record<string, unknown>> {
  const type = (request.headers.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase()
  if (type !== 'application/json')
    throw new StrutvaneError('unsupported_media_type', { status: 415 })
  const text = await readBody(request)
  try {
    const value: unknown = JSON.parse(text)
    if (typeof value === 'object' && value !== null && !Array.isArray(value))
      return value as Record<string, unknown>
  } catch {
    // fall through
  }
  throw new StrutvaneError('malformed_request', { status: 400 })
}

const originOf = (url: string): string | undefined => {
  try {
    return new URL(url).origin
  } catch {
    return undefined
  }
}

/**
 * Refuse cross-site calls to state-changing endpoints (defence in depth, on top of `SameSite=Lax`
 * cookies and the JSON content type). Requests without `Origin` and `Sec-Fetch-Site` (non-browser
 * clients) pass: they carry no ambient browser credentials.
 *
 * The refusal is 403 `origin_not_trusted` whose detail names `APP_URL`'s origin (`appOrigin`,
 * the app's own public address) and the two fixes, never the request's `Origin` (framework#127,
 * acceptance A-05: a bare `forbidden` left people guessing). Exactly the same origins pass as
 * before: `APP_URL`'s, the request's own (the address the browser posted to, so a page and API on
 * one address always work) and `trustedOrigins`. A page on one address calling the API at another
 * spelling (`http://127.0.0.1:3000` → `http://localhost:3000`) is cross-origin to the browser and
 * stays refused: no loopback alias is trusted implicitly (list it in `trustedOrigins` to use it).
 */
function assertSameSite(request: Request, trusted: ReadonlySet<string>, appOrigin: string): void {
  const refuse = () =>
    new StrutvaneError('origin_not_trusted', { status: 403, params: { appOrigin } })
  if (request.headers.get('sec-fetch-site')?.toLowerCase() === 'cross-site') throw refuse()
  const origin = request.headers.get('origin')
  if (origin === null) return
  if (origin === originOf(request.url) || trusted.has(origin)) return
  throw refuse()
}

const json = (body: unknown, status: number, headers: Headers): Response => {
  const out = new Headers(headers)
  out.set('content-type', 'application/json')
  out.set('cache-control', 'no-store')
  return new Response(JSON.stringify(body), { status, headers: out })
}

const publicActor = (actor: Actor) => ({
  id: actor.id,
  type: actor.type,
  roles: actor.roles,
  ...(actor.tenantId ? { tenantId: actor.tenantId } : {}),
})

/** Renders one error as this request's problem answer (see http/problem.ts), keeping `headers`. */
type Fail = (error: StrutvaneError, headers?: Headers) => Response

const toResponse = (
  result: IdentityResult<{ readonly actor: Actor } | null>,
  fail: Fail,
  status = 200,
) => {
  if (!result.ok) {
    const error = new StrutvaneError(result.error.code, { status: result.error.status })
    const headers = new Headers(result.headers)
    if (result.error.retryAfterSeconds !== undefined)
      headers.set('retry-after', String(result.error.retryAfterSeconds))
    return fail(error, headers)
  }
  return result.value === null
    ? new Response(null, { status: 204, headers: result.headers })
    : json({ actor: publicActor(result.value.actor) }, status, result.headers)
}

const text = (v: unknown): string => (typeof v === 'string' ? v : '')

/** Both header sets (cookies the engine set on either call). */
const mergeHeaders = (a: Headers, b: Headers): Headers => {
  const out = new Headers(a)
  for (const [k, v] of b) out.append(k, v)
  return out
}

/**
 * The tenant member endpoints, for the tenant's owners only. A non-owner, a non-member and an
 * unknown tenant all get the same 403, so tenants cannot be probed.
 */
async function handleMembers(
  request: Request,
  tenantId: string,
  userId: string | undefined,
  deps: {
    readonly engine: IdentityEngine
    readonly roles: readonly string[]
    /** The role that manages a tenant: `owner` (reserved; never a platform role). */
    readonly ownerRole: string
    /** Sends invitations (native engine). Without it (Better Auth), `POST` is a plain 404. */
    readonly invite?: NativeIdentityEngine['inviteMember'] | undefined
    /** Renders this request's problem answers. */
    readonly fail: Fail
  },
): Promise<Response> {
  const { fail } = deps
  // Managing a team's members is for a signed-in OWNER in a browser session, never a personal
  // access token: a token reaches team DATA with `X-Tenant-Id` (B-19), but a leaked token must
  // not be able to remove members or send invitations in the owner's name.
  if (isBearerRequest(request)) return fail(new StrutvaneError('forbidden', { status: 403 }))
  const auth = await deps.engine.authenticate(request)
  const actor = auth.actor
  if (!actor) return fail(new UnauthenticatedError(), auth.headers)
  const forbidden = () => fail(new StrutvaneError('forbidden', { status: 403 }))
  const invalid = () => fail(new StrutvaneError('validation_failed', { status: 422 }))
  if (
    !UUID.test(tenantId) ||
    actor.tenantId?.toLowerCase() !== tenantId.toLowerCase() ||
    !actor.roles.includes(deps.ownerRole)
  )
    return forbidden()
  const fromResult = <T>(r: IdentityResult<T>): T | Response =>
    r.ok ? r.value : toResponse({ ...r, ok: false }, fail)
  const roster = fromResult(await deps.engine.listMembersAsSystem({ tenantId }))
  if (roster instanceof Response) return roster
  const method = request.method
  if (method === 'GET' && userId === undefined) return json({ data: roster }, 200, auth.headers)
  if (method === 'POST' && userId === undefined) {
    // Adding a member is an INVITATION to an address (mailed, bound to it, accepted by its
    // owner), never a direct add: an account joins a tenant only by its own consent. The answer
    // is the same for every address, with or without an account, and never carries a name.
    if (!deps.invite) return fail(new StrutvaneError('not_found', { status: 404 }))
    const body = await readJson(request)
    const role = text(body['role'])
    if (!deps.roles.includes(role)) return invalid()
    const sent = await deps.invite({ tenantId, email: text(body['email']), role }, request)
    if (!sent.ok) return toResponse({ ...sent, ok: false }, fail)
    return json(sent.value, 202, mergeHeaders(auth.headers, sent.headers))
  }
  if (method === 'DELETE' && userId !== undefined) {
    const target = roster.find((m) => m.userId.toLowerCase() === userId.toLowerCase())
    if (!target) return fail(new StrutvaneError('not_found', { status: 404 }))
    const owners = roster.filter((m) => m.roles.includes(deps.ownerRole))
    if (target.roles.includes(deps.ownerRole) && owners.length <= 1) return invalid()
    const removed = await deps.engine.removeMemberAsSystem({ tenantId, userId: target.userId })
    if (!removed.ok) return toResponse({ ...removed, ok: false }, fail)
    return new Response(null, { status: 204, headers: auth.headers })
  }
  return fail(new StrutvaneError('not_found', { status: 404 }))
}

/**
 * Point the invitation mail at the auth API's own accept page (`{api}/auth/team-invitations`,
 * B-06) unless `config/auth.ts` names another path (`links.invitationPath`, e.g. a front-end
 * screen). The page works in every app, API-only ones included.
 */
function withInvitationPath(
  config: ReturnType<typeof engineConfigFrom>,
  path: string,
): ReturnType<typeof engineConfigFrom> {
  if (config.links?.invitationPath !== undefined) return config
  return { ...config, links: { ...config.links, invitationPath: path } }
}

/**
 * The CSRF token the framework gave this browser (the `XSRF-TOKEN` cookie), for the forms of the
 * engine's own pages. Only ever echoed back into a page served to the same browser, with
 * `no-store` and a CSP that loads nothing: it is the browser's own value, readable by its own
 * scripts anyway. `undefined` when there is none (the form post then gets the framework's 419).
 */
function xsrfToken(request: Request): string | undefined {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const at = part.indexOf('=')
    if (at > 0 && part.slice(0, at).trim() === XSRF_COOKIE) {
      const value = part.slice(at + 1).trim()
      // The framework's tokens are base64url; anything else is not one of its tokens.
      return /^[A-Za-z0-9_-]{16,128}$/.test(value) ? value : undefined
    }
  }
  return undefined
}

/** Create the auth provider (a factory so every app and test gets fresh state). */
export function createAuthProvider(): Provider {
  let permissions: StrutvanePermissionProvider | undefined
  let identity: AppIdentity | undefined
  return defineProvider({
    name: '@strutvane/auth',
    register(app) {
      // One source for the session cookie's name (#105): bound here, before the framework builds
      // its HTTP app, so its CSRF check reads exactly the name the engine sets. A binding that
      // already exists is checked against the engine's name at boot.
      if (!app.container.has(SessionCookieToken)) {
        const appUrl = section<{ url?: string }>(app, 'app')?.url ?? 'http://localhost:3000'
        const base = section<{ cookie?: string }>(app, 'session')?.cookie
        app.container.value(
          SessionCookieToken,
          sessionCookieName({
            ...(base !== undefined ? { base } : {}),
            secure: new URL(appUrl).protocol === 'https:',
          }),
        )
      }
      app.container.singleton(PermissionProviderToken, () => {
        if (!permissions)
          throw new Error(
            'Policies are not loaded yet (resolve PermissionProviderToken after boot)',
          )
        return permissions
      })
    },
    async boot(app) {
      for (const definition of AUTH_ERRORS) {
        const registry = app.make(ErrorRegistryToken)
        if (!registry.get(definition.code)) registry.register(definition)
      }
      const root = section<{ root?: string }>(app, 'app')?.root ?? process.cwd()
      const appUrl = section<{ url?: string }>(app, 'app')?.url ?? 'http://localhost:3000'
      const loadedAuth = section<AppAuthConfig>(app, 'auth')
      // A config/auth.ts the app never registered stops the boot (fail closed) instead
      // of running with the package defaults.
      const appRoot = projectRoot(app, root)
      assertAuthConfigLoaded(loadedAuth, appRoot)
      const cfg = loadedAuth ?? {}
      // The framework's rule (config tree, else config/tenancy.ts), so auth and the ORM agree.
      const tenancy = (await tenancySettings(section(app, 'tenancy'), appRoot)) as
        | AppTenancyConfig
        | undefined
      const logger = app.make(LoggerToken)
      // The role map is compiled (and validated) before the policies load, so a typo in
      // config/auth.ts fails the boot with a clear message.
      const roles = compileRoleMap({
        ...(cfg.roles ? { roles: cfg.roles } : {}),
        ...(cfg.wildcardExclude ? { wildcardExclude: cfg.wildcardExclude } : {}),
        ...(cfg.newModelDefaults ? { newModelDefaults: cfg.newModelDefaults } : {}),
      })
      // Framework (class) policies stay with the framework's PolicyRegistry; auth compiles only
      // definePolicy(...) files (AUTH-3: both styles live in app/policies).
      const policies = await loadPolicies(root, {
        onFrameworkPolicy: (file) =>
          logger.debug('auth: a framework policy is left to the framework gate', { file }),
      })
      // The fields of resources without an auth policy (the app's generated resources.json), so a
      // role allowed to view one may also filter and sort it (charts N-08).
      const resources = readResourceFields(appRoot)
      for (const problem of resources.problems) logger.warn(`auth: ${problem}`)
      permissions = createPermissionProvider(policies, {
        roles,
        resourceFields: resources.fields,
        // Tenant and owner columns of resources without a policy (framework 0.5.6+, B-02), so
        // tenant wildcards and `own` grants reach generated resources. Only when the app opted in
        // with `generatedResources: 'role-map'` (the same `auth` config tree the framework reads):
        // without the opt-in nothing new opens, not even through `permissions.can()` called from
        // hand-written routes or screens. Absent or any other value: as before.
        ...(generatedResourcesOptIn(cfg) ? { catalog: appResourceCatalog(app.container) } : {}),
      })
      // Field-level read/write rules ride on the framework's resource hooks (integration map §4).
      registerFieldRules(app.make(HooksToken), permissions)

      const seedEmail = cfg.seedAdmin?.email?.toLowerCase()
      const seedRole = cfg.seedAdmin?.role ?? 'admin'
      const defaultRoles = [...(cfg.defaultRoles ?? [])]
      // The admin role belongs to the seeded ACCOUNT (by id), never to whoever registers the email.
      let seedUserId: string | undefined
      const cookie = app.make(SessionCookieToken)
      const tenancyOn = tenancy?.enabled === true
      // One tenant header for the header resolver and a token's team (checked: a bad name stops
      // the boot here, with the fix, rather than at the first request).
      const tenantHeader = tenantHeaderName(tenancy?.header)
      const testing = section<{ env?: string }>(app, 'app')?.env === 'testing'
      // The same mailer and event sink the operator commands use (identity/app-ports.ts).
      const { mailer, events } = identityPorts(app, logger)
      // APP_URL's origin, named in the origin refusal's public detail (its fix). Never the raw
      // setting: an unparseable APP_URL (perhaps holding a credential) stops the boot instead.
      const appOrigin = originOf(appUrl)
      if (appOrigin === undefined)
        throw new TypeError('Invalid APP_URL: it must be an absolute http(s) URL')
      const trustedOrigins = new Set<string>()
      for (const o of [appUrl, ...(cfg.trustedOrigins ?? [])]) {
        const origin = originOf(o)
        if (origin === undefined) throw new TypeError(`Invalid trusted origin ${JSON.stringify(o)}`)
        trustedOrigins.add(origin)
      }
      const betterAuth = cfg.identity === 'better-auth'
      // The DB_* values as the framework loaded them: `.env` is not in process.env (N-02).
      const bootEnv = frameworkEnv(app)
      identity = await createAppIdentity({
        auth: cfg,
        appUrl,
        root,
        database: section<AppDatabaseSection>(app, 'database'),
        frameworkDatabase: app.container.has(DatabaseToken) ? app.make(DatabaseToken) : undefined,
        // MySQL and MariaDB run on the app's own ORM connection (resolved only when used).
        frameworkConnection: app.container.has(DatabaseConnectionToken)
          ? () => app.make(DatabaseConnectionToken)
          : undefined,
        env: bootEnv,
        // APP_ENV as the app resolved it: the production TLS rules and the test database.
        environment: envName(section<{ env?: unknown }>(app, 'app')?.env) ?? appEnvironment(app),
        tenantHeader,
        appKey:
          section<{ key?: string }>(app, 'app')?.key ||
          bootEnv?.['APP_KEY'] ||
          process.env['APP_KEY'],
        logger,
        engineConfig: withInvitationPath(
          engineConfigFrom(cfg, { tenancy: tenancyOn, sessionCookie: cookie.base }),
          `${apiBase(section(app, 'api'))}/auth/team-invitations`,
        ),
        mailer,
        events,
        defaultRoles,
        deliverPasswordReset: async () => undefined,
        // The deprecated adapter has no stored global roles: v1's rule, bound to the account id.
        ...(betterAuth
          ? {
              globalRoles: ({ userId }: { readonly userId: string }) =>
                seedUserId !== undefined && userId === seedUserId ? [seedRole] : defaultRoles,
            }
          : {}),
      })
      // #105: the engine and the framework's CSRF check must agree on the session cookie name.
      if (identity.native && identity.native.auth.cookieNames.session !== cookie.name) {
        await identity.close()
        throw new Error(
          `@strutvane/auth: the session cookie is "${identity.native.auth.cookieNames.session}" but SessionCookieToken says "${cookie.name}"; bind SessionCookieToken from config/session.ts only`,
        )
      }
      const native = identity.engine
      // `GET {api}/auth/features` (RFC-0030 §3.3): fixed for the life of the process, so built
      // once. The deprecated Better Auth adapter reports the config's switches.
      const engineFeatures = resolveFeatures(cfg, { tenancy: tenancyOn })
      const featuresBody = JSON.stringify(
        featuresReport({
          features: identity.native?.auth.config.features ?? {
            ...engineFeatures,
            passwordReset: engineFeatures.password,
          },
          screens: resolveScreens(cfg),
          teamsServed: tenancyOn,
          environment: envName(section<{ env?: unknown }>(app, 'app')?.env) ?? appEnvironment(app),
        }),
      )
      if (seedEmail && cfg.seedAdmin?.password) {
        // Idempotent: a persistent store already holds the account after the first boot. An
        // existing account is never modified (its password may have been changed since).
        const existing = await native.findUserAsSystem({ email: seedEmail })
        const seeded =
          existing.ok && existing.value
            ? { ok: true as const, value: existing.value }
            : existing.ok
              ? await native.createUserAsSystem({
                  email: seedEmail,
                  password: cfg.seedAdmin.password,
                  name: 'Administrator',
                })
              : existing
        // Fail the boot: otherwise operators are locked out without noticing.
        if (!seeded.ok) {
          await identity.close()
          throw new Error(
            `@strutvane/auth: could not create the seed admin (${seeded.error.code}); check seedAdmin in config/auth.ts`,
          )
        }
        seedUserId = seeded.value.id
        // Native engine: the role is stored with the account (user_roles), once; an operator may
        // change it afterwards. A role the engine does not know fails the boot (fail closed).
        const engineAuth = identity.native?.auth
        if (engineAuth) {
          const held = await engineAuth.system.rolesOf(seeded.value.id)
          if (!held.includes(seedRole))
            await engineAuth.system
              .setRoles(seeded.value.id, [...held, seedRole])
              .catch(async () => {
                await identity?.close()
                throw new Error(
                  `@strutvane/auth: seedAdmin.role "${seedRole}" is not a role of this app (config/auth.ts roles)`,
                )
              })
        }
      } else if (seedEmail) {
        logger.warn('seedAdmin.email is set without a password; no seed admin was created')
      }

      // A deleted account keeps nothing of auth: its sessions, tokens, passkeys and memberships
      // go with the `users` row (in the same transaction on SQL stores; user-deletion.ts).
      const forgettable = identity.native?.auth
      if (forgettable)
        registerUserDeletion(app.make(HooksToken) as Parameters<typeof registerUserDeletion>[0], {
          sqlStore: identity.driver === 'database',
          forget: (userId) => forgettable.system.forgetUser(userId),
        })

      const base = `${apiBase(section(app, 'api'))}/auth`
      const proxies = trustedProxies(cfg.trustedProxies)
      // One problem shape for every auth answer (B-07): the framework's registry and catalogs.
      const render = createProblemRenderer({
        registry: app.make(ErrorRegistryToken),
        messages: app.container.has(MessagesToken) ? app.make(MessagesToken) : undefined,
      })
      const engineHandler = identity.native
        ? createAuthHandler(identity.native.auth, {
            // Team routes exist only with tenancy on, like TENANT_ROUTES: otherwise any signed-in
            // user could create a team and hold its owner role in an app that never scopes by it.
            withoutFeatures: tenancyOn ? [] : ['teams'],
            // The engine sees paths without `base` (engineRoutes below); its pages need it back.
            mountPath: base,
            // The engine's errors in the framework's shape. The hook payload's request id is not
            // reachable from here, so engine answers carry `X-Request-Id` (set by the framework)
            // but a `traceId` in the body only through the hook (see `fail` below).
            renderError: (error, request) =>
              render(error, { request, ...engineRequests.get(request) }),
            // The invitation page's button posts a form: it needs the framework's CSRF token,
            // which the framework hands the browser in the XSRF-TOKEN cookie. The framework's CSRF
            // check verifies `_token` before this hook runs (a post without it gets 419;
            // test/csrf-origins.test.ts); the engine's same-origin check is the second guard.
            formToken: (request) => xsrfToken(request),
            onError: (route, error) =>
              logger.error('auth route failure', {
                route,
                error: error instanceof Error ? error.message : String(error),
              }),
          })
        : undefined
      /** Serve one engine route: the body is read with the 16 KiB streaming cap first. */
      /** What an engine error needs from the outer request: its path and the request id. */
      const engineRequests = new WeakMap<
        Request,
        { readonly instance: string; readonly requestId: string | undefined }
      >()
      const engineRoutes = engineHandler
        ? async (
            request: Request,
            path: string,
            requestId: string | undefined,
          ): Promise<Response> => {
            const url = new URL(request.url)
            url.pathname = path
            const hasBody = request.method !== 'GET' && request.method !== 'HEAD'
            const body = hasBody ? await readBody(request) : undefined
            const inner = new Request(url, {
              method: request.method,
              headers: request.headers,
              ...(body !== undefined && body !== '' ? { body } : {}),
            })
            engineRequests.set(inner, {
              instance: problemInstance(new URL(request.url).pathname),
              requestId,
            })
            return engineHandler(inner, { ip: resolveClientIp(request, proxies) })
          }
        : undefined
      const tenancyOptions =
        tenancy?.enabled === true
          ? {
              tenancy: {
                resolvers: [
                  sessionResolver(),
                  // A personal access token's team (B-19): the native engine decides it (bound
                  // team, current membership) and names a refused one, which resolves here to a
                  // tenant the actor is not in, so authenticateRequest answers 403.
                  tokenTeamResolver(),
                  // Only tenant-less service actors (internal callers) may pick a tenant by header;
                  // anonymous, session and token requests never can.
                  headerResolver({
                    header: tenantHeader,
                    trust: ({ actor }) => actor?.type === 'service' && actor.tenantId === undefined,
                  }),
                ],
                strategy: tenancy.strategy ?? 'shared',
              },
            }
          : {}
      const hooks = app.make(HooksToken)
      hooks.on(
        HTTP_HOOKS.request,
        async (payload, control) => {
          const p = payload as HttpRequestHookPayload
          // The socket peer (never a header) keys the per-IP limits. Without it the engine falls
          // back to a shared bucket (fail closed) and warns once. In-process test requests
          // (`app.handle()` under APP_ENV=testing) have no socket: they count as loopback, the
          // same single bucket, without the warning (AUTH-6).
          const peer = p.clientAddress ?? (testing ? TEST_PEER_ADDRESS : undefined)
          if (peer !== undefined) attachRequestMeta(p.request, { remoteAddress: peer })
          const url = new URL(p.request.url)
          const answer = (response: Response) => {
            control.stop()
            return { ...p, response }
          }
          const requestId = hookRequestId(p)
          const fail: Fail = (error, headers) =>
            render(error, { request: p.request, requestId, ...(headers ? { headers } : {}) })
          if (url.pathname.startsWith(`${base}/`)) {
            try {
              const route = `${p.request.method} ${url.pathname.slice(base.length)}`
              if (p.request.method !== 'GET' && p.request.method !== 'HEAD')
                assertSameSite(p.request, trustedOrigins, appOrigin)
              const members =
                tenancy?.enabled === true ? MEMBERS.exec(url.pathname.slice(base.length)) : null
              if (members)
                return answer(
                  await handleMembers(p.request, members[1] ?? '', members[2], {
                    engine: native,
                    // Tenant roles only: a platform role is never given inside a tenant.
                    roles: identity?.native
                      ? identity.native.auth.config.tenantRoles
                      : cfg.roles
                        ? partitionRoles(cfg.roles).tenant
                        : BETTER_AUTH_TENANT_ROLES,
                    ownerRole: identity?.native ? identity.native.ownerRole : 'owner',
                    invite: identity?.native?.inviteMember,
                    fail,
                  }),
                )
              // Without tenancy the tenant endpoints do not exist: otherwise any signed-in user
              // could create a tenant and act as its `owner` in an app that never scopes by tenant.
              if (tenancy?.enabled !== true && TENANT_ROUTES.has(route))
                return answer(fail(new StrutvaneError('not_found', { status: 404 })))
              switch (route) {
                case 'POST /sign-up': {
                  // Deny by default: only an explicit `registration: true` opens public sign-up.
                  if (cfg.registration !== true && cfg.features?.registration !== true)
                    return answer(fail(new StrutvaneError('forbidden', { status: 403 })))
                  const body = await readJson(p.request)
                  const input = {
                    email: text(body['email']),
                    password: text(body['password']),
                    name: text(body['name']),
                  }
                  return answer(toResponse(await native.signUp(input, p.request), fail, 201))
                }
                case 'POST /sign-in': {
                  const body = await readJson(p.request)
                  const input = { email: text(body['email']), password: text(body['password']) }
                  return answer(toResponse(await native.signIn(input, p.request), fail))
                }
                case 'POST /tenants': {
                  const body = await readJson(p.request)
                  const input = { name: text(body['name']), slug: text(body['slug']) }
                  const result = await native.createTenant(input, p.request)
                  return answer(
                    result.ok
                      ? json(result.value, 201, result.headers)
                      : toResponse({ ...result, ok: false }, fail),
                  )
                }
                case 'GET /tenants': {
                  const result = await native.listTenants(p.request)
                  return answer(
                    result.ok
                      ? json({ data: result.value }, 200, result.headers)
                      : toResponse({ ...result, ok: false }, fail),
                  )
                }
                case 'POST /switch-tenant': {
                  const body = await readJson(p.request)
                  return answer(
                    toResponse(
                      await native.switchTenant({ tenantId: text(body['tenantId']) }, p.request),
                      fail,
                    ),
                  )
                }
                case 'POST /sign-out':
                  return answer(toResponse(await native.signOut(p.request), fail))
                case 'GET /features':
                  // Public booleans, the same for every caller: cacheable for a minute.
                  return answer(
                    new Response(featuresBody, {
                      status: 200,
                      headers: {
                        'content-type': 'application/json',
                        'cache-control': 'public, max-age=60',
                      },
                    }),
                  )
                case 'GET /me': {
                  const auth = await native.authenticate(p.request)
                  if (!auth.actor) return answer(fail(new UnauthenticatedError(), auth.headers))
                  return answer(json({ actor: publicActor(auth.actor) }, 200, auth.headers))
                }
                default:
                  // The engine's own routes (Fortify's names), each only while its feature is on;
                  // anything else is the engine's plain 404.
                  if (engineRoutes)
                    return answer(
                      await engineRoutes(p.request, url.pathname.slice(base.length), requestId),
                    )
                  return answer(fail(new StrutvaneError('not_found', { status: 404 })))
              }
            } catch (error) {
              if (error instanceof StrutvaneError) return answer(fail(error))
              throw error
            }
          }
          const outcome = await authenticateRequest(p.request, {
            engine: native,
            ...tenancyOptions,
            renderProblem: fail,
          })
          if (!outcome.ok) return answer(outcome.response)
          // A token limited to some abilities (`invoice.view`) is refused on the app's own routes:
          // their authorization (the framework's policy gate, ResourceController) knows nothing
          // of token abilities yet, so it could not hold the token to them. Refusing is the
          // fail-closed answer; a token with every ability (`*`) acts as its user.
          const abilities = tokenAbilitiesOf(outcome.state.actor)
          if (abilities !== undefined && !abilities.includes('*'))
            return answer(
              fail(
                new StrutvaneError('insufficient_token_ability', { status: 403 }),
                outcome.state.headers,
              ),
            )
          return {
            ...p,
            actor: outcome.state.actor,
            tenant: outcome.state.tenant,
            headers: outcome.state.headers,
          }
        },
        { name: 'auth.identity' },
      )
    },
    async shutdown() {
      await identity?.close()
      identity = undefined
    },
  })
}

/** The auth provider for `strutvane.config.ts`. */
const provider: Provider = createAuthProvider()
export default provider
