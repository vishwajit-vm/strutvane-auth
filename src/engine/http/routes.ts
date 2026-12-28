/**
 * The example HTTP adapter: Fortify-style routes on Fetch `Request`/`Response`, so it runs under
 * `node:http` (see `node.ts`), Hono or any Fetch server.
 *
 * It is deliberately thin: parse JSON, call one service method, map `AuthError` to an RFC 9457
 * problem. The framework replaces it with its router, its CSRF middleware (spike 12) and its
 * problem renderer; the services do not change.
 *
 * Rules shown here that the framework must keep:
 * - **A disabled feature has no routes.** Its paths fall through to the same 404 as an unknown
 *   path, byte for byte (`test/features.test.ts` compares them).
 * - **Unsafe cookie requests must come from the app's own origin** (`Sec-Fetch-Site: same-origin`
 *   or an exact `Origin`; never `same-site` or `null`). The framework adds the token fallback for
 *   plain-http and form posts (review F-07).
 * - **JSON bodies need `application/json`** and are capped at 16 KiB.
 * - **A bearer token never falls back to the cookie.**
 *
 * @module
 */
import type { Auth } from '../auth.ts'
import type { AuthFeatures } from '../config.ts'
import { AUTH_MESSAGES, AuthError } from '../errors.ts'
import type { AuthRequest } from '../ports/cookies.ts'
import { fetchCookieJar } from './cookies.ts'

type Json = Record<string, unknown>

/** What a route handler receives. */
interface RouteContext {
  readonly req: AuthRequest
  readonly body: Json
  readonly params: Readonly<Record<string, string>>
  readonly query: URLSearchParams
  readonly request: Request
}

interface Route {
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  readonly path: string
  readonly feature?: keyof AuthFeatures
  /** Bearer-authenticated API route: cookies are ignored and no origin check applies. */
  readonly bearer?: boolean
  /**
   * Also accepts an HTML form post (`application/x-www-form-urlencoded`, a page's own button). The
   * form's fields are never read: everything the route needs is in its path.
   */
  readonly form?: boolean
  readonly handle: (ctx: RouteContext) => Promise<unknown>
}

const MAX_BODY = 16 * 1024

function problem(error: AuthError): Response {
  const body: Json = {
    type: 'about:blank',
    title: AUTH_MESSAGES[error.code],
    status: error.status,
    code: error.code,
  }
  if (error.issues.length > 0) body['issues'] = error.issues
  const headers = new Headers({
    'content-type': 'application/problem+json',
    'cache-control': 'no-store',
  })
  if (error.retryAfterSeconds !== undefined)
    headers.set('retry-after', String(error.retryAfterSeconds))
  return new Response(JSON.stringify(body), { status: error.status, headers })
}

/** Escape text for an HTML attribute or element body. */
function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

/**
 * A minimal, script-free HTML page. The CSP allows nothing to load and forms to post only to this
 * origin; `no-referrer` keeps the signed link out of any Referer header.
 */
function htmlPage(status: number, title: string, body: string): Response {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escapeHtml(title)}</title></head><body><main><h1>${escapeHtml(title)}</h1>${body}</main></body></html>`
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy':
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
    },
  })
}

/**
 * The confirmation page for a verification link: one button that POSTs the same URL. The handler
 * may see the path with its mount stripped (the app provider serves the engine under
 * `{api}/auth` and passes `/email/verify/...`), so the form action puts `mountPath` back in front:
 * without it the button posted to `/email/verify/...`, outside the auth API, and verification
 * failed (VAPT run of 2026-12-02).
 */
function verifyPage(request: Request, mountPath: string): Response {
  const url = new URL(request.url)
  const action = escapeHtml(`${mountPath}${url.pathname}${url.search}`)
  return htmlPage(
    200,
    'Confirm your email address',
    `<form method="post" action="${action}"><button type="submit">Confirm my email address</button></form>`,
  )
}

/** A browser form post (the page's button) rather than an API call: answer with a page. */
function wantsHtml(request: Request): boolean {
  const accept = (request.headers.get('accept') ?? '').toLowerCase()
  return accept.includes('text/html') && !accept.includes('application/json')
}

/** A hidden form field carrying the front end's CSRF token, when the host app has one. */
function tokenField(token: string | undefined): string {
  return token === undefined || token === ''
    ? ''
    : `<input type="hidden" name="_token" value="${escapeHtml(token)}">`
}

/**
 * The page a team invitation mail links to (B-06): it works without any front end. It never looks
 * the invitation up, so the page reveals nothing about it (a mail scanner that opens the link
 * learns nothing and accepts nothing). A signed-in visitor gets one button that POSTs the same URL;
 * anyone else is told to sign in with the invited address first.
 */
function invitationPage(
  request: Request,
  mountPath: string,
  signedIn: boolean,
  formToken: string | undefined,
  appUrl: string,
): Response {
  if (!signedIn)
    return htmlPage(
      200,
      'Join the team',
      `<p>Sign in with the email address this invitation was sent to, then open the link from the mail again.</p><p><a href="${escapeHtml(appUrl)}/">Go to the app</a></p>`,
    )
  const url = new URL(request.url)
  const action = escapeHtml(`${mountPath}${url.pathname}`)
  return htmlPage(
    200,
    'Join the team',
    `<p>Accept this invitation as the account you are signed in with. It works only for the email address it was sent to.</p><form method="post" action="${action}">${tokenField(formToken)}<button type="submit">Accept the invitation</button></form>`,
  )
}

/** What the route table needs from the handler's options. */
interface RouteOptions {
  readonly mountPath: string
  readonly formToken: (request: Request) => string | undefined
}

function routes(
  auth: Auth,
  { mountPath, formToken }: RouteOptions = { mountPath: '', formToken: () => undefined },
): readonly Route[] {
  return [
    {
      method: 'GET',
      path: '/user',
      handle: async ({ req }) =>
        (await auth.state(req)) ?? Promise.reject(new AuthError('unauthenticated')),
    },
    {
      method: 'POST',
      path: '/login',
      feature: 'password',
      handle: ({ req, body }) =>
        auth.passwords.login(req, body as { email: unknown; password: unknown }),
    },
    {
      method: 'POST',
      path: '/logout',
      handle: async ({ req }) => await auth.passwords.logout(req),
    },
    {
      method: 'POST',
      path: '/register',
      feature: 'registration',
      handle: ({ req, body }) =>
        auth.passwords.register(req, body as { name: unknown; email: unknown }),
    },
    {
      method: 'POST',
      path: '/forgot-password',
      feature: 'passwordReset',
      handle: ({ req, body }) => auth.passwordReset.request(req, { email: body['email'] }),
    },
    {
      method: 'POST',
      path: '/reset-password',
      feature: 'passwordReset',
      handle: async ({ req, body }) =>
        await auth.passwordReset.reset(req, { token: body['token'], password: body['password'] }),
    },
    {
      method: 'PUT',
      path: '/user/password',
      feature: 'password',
      handle: async ({ req, body }) =>
        await auth.passwords.change(req, { current: body['current'], password: body['password'] }),
    },
    {
      method: 'POST',
      path: '/user/confirm-password',
      feature: 'passwordConfirmation',
      handle: async ({ req, body }) =>
        await auth.passwords.confirm(req, { password: body['password'] }),
    },
    {
      method: 'POST',
      path: '/email/verification-notification',
      feature: 'emailVerification',
      handle: ({ req }) => auth.verification.resend(req),
    },
    {
      // Opening the mailed link only SHOWS a page with a button. Mail scanners and link previews
      // fetch every URL in a mail; a GET that verified (and, for a never-verified account, wiped
      // its credentials) would let them do it before the owner ever clicks.
      method: 'GET',
      path: '/email/verify/:id/:hash',
      feature: 'emailVerification',
      handle: async ({ request }) => verifyPage(request, mountPath),
    },
    {
      method: 'POST',
      path: '/email/verify/:id/:hash',
      feature: 'emailVerification',
      handle: async ({ req, params, query, request }) => {
        const parts = {
          id: params['id'],
          hash: params['hash'],
          expires: query.get('expires') ?? undefined,
          signature: query.get('signature') ?? undefined,
        }
        if (!wantsHtml(request)) return await auth.verification.verify(req, parts)
        // The page's own form: answer with a page too (an error is still the right status).
        try {
          const result = await auth.verification.verify(req, parts)
          return result.status === 'verified'
            ? htmlPage(
                200,
                'Email address verified',
                `<p><a href="${escapeHtml(auth.config.appUrl)}/">Continue</a></p>`,
              )
            : htmlPage(
                200,
                'Email address verified',
                `<p>Choose a new password to finish.</p><p><a href="${escapeHtml(`${auth.config.appUrl}/reset-password/${result.token}`)}">Choose a password</a></p>`,
              )
        } catch (error) {
          if (!(error instanceof AuthError)) throw error
          return htmlPage(error.status, AUTH_MESSAGES[error.code], '')
        }
      },
    },
    {
      method: 'POST',
      path: '/email-link',
      feature: 'emailLink',
      handle: ({ req, body }) => auth.emailLink.request(req, { email: body['email'] }),
    },
    {
      method: 'POST',
      path: '/email-link/:token',
      feature: 'emailLink',
      handle: ({ req, params, body }) =>
        auth.emailLink.consume(req, { token: params['token'], remember: body['remember'] }),
    },
    {
      method: 'POST',
      path: '/two-factor-challenge',
      feature: 'twoFactor',
      handle: ({ req, body }) => auth.twoFactor.challenge(req, body),
    },
    {
      method: 'POST',
      path: '/user/two-factor-authentication',
      feature: 'twoFactor',
      handle: ({ req }) => auth.twoFactor.enable(req),
    },
    {
      method: 'DELETE',
      path: '/user/two-factor-authentication',
      feature: 'twoFactor',
      handle: async ({ req }) => await auth.twoFactor.disable(req),
    },
    {
      method: 'POST',
      path: '/user/confirmed-two-factor-authentication',
      feature: 'twoFactor',
      handle: ({ req, body }) => auth.twoFactor.confirm(req, { code: body['code'] }),
    },
    {
      method: 'POST',
      path: '/user/two-factor-recovery-codes',
      feature: 'twoFactor',
      handle: ({ req }) => auth.twoFactor.regenerateRecoveryCodes(req),
    },
    {
      method: 'GET',
      path: '/user/sessions',
      feature: 'browserSessions',
      handle: ({ req }) => auth.sessions.list(req),
    },
    {
      method: 'DELETE',
      path: '/user/sessions/:handle',
      feature: 'browserSessions',
      handle: async ({ req, params }) =>
        await auth.sessions.revoke(req, { handle: params['handle'] }),
    },
    {
      method: 'DELETE',
      path: '/user/other-sessions',
      feature: 'browserSessions',
      handle: async ({ req }) => ({ revoked: await auth.sessions.revokeOthers(req) }),
    },
    {
      method: 'GET',
      path: '/user/api-tokens',
      feature: 'apiTokens',
      handle: ({ req }) => auth.tokens.list(req),
    },
    {
      method: 'POST',
      path: '/user/api-tokens',
      feature: 'apiTokens',
      handle: ({ req, body }) =>
        auth.tokens.create(req, {
          name: body['name'],
          abilities: body['abilities'],
          expiresInDays: body['expiresInDays'],
        }),
    },
    {
      method: 'DELETE',
      path: '/user/api-tokens/:id',
      feature: 'apiTokens',
      handle: async ({ req, params }) => await auth.tokens.revoke(req, { id: params['id'] }),
    },
    {
      method: 'GET',
      path: '/api/me',
      feature: 'apiTokens',
      bearer: true,
      handle: async ({ request }) => {
        const token = await auth.tokens.authenticate(request.headers.get('authorization'))
        if (!token) throw new AuthError('unauthenticated')
        return { id: token.user.id, abilities: token.token.abilities }
      },
    },
    {
      method: 'POST',
      path: '/user/passkeys/options',
      feature: 'passkeys',
      handle: ({ req }) => auth.passkeys.registrationOptions(req),
    },
    {
      method: 'POST',
      path: '/user/passkeys',
      feature: 'passkeys',
      handle: ({ req, body }) =>
        auth.passkeys.register(req, { response: body['response'], name: body['name'] }),
    },
    {
      method: 'GET',
      path: '/user/passkeys',
      feature: 'passkeys',
      handle: ({ req }) => auth.passkeys.list(req),
    },
    {
      method: 'PATCH',
      path: '/user/passkeys/:id',
      feature: 'passkeys',
      handle: async ({ req, params, body }) =>
        await auth.passkeys.rename(req, { id: params['id'], name: body['name'] }),
    },
    {
      method: 'DELETE',
      path: '/user/passkeys/:id',
      feature: 'passkeys',
      handle: async ({ req, params }) => await auth.passkeys.remove(req, { id: params['id'] }),
    },
    {
      method: 'POST',
      path: '/passkeys/options',
      feature: 'passkeys',
      handle: ({ req, body }) => {
        const mode = body['mode']
        if (mode !== 'passwordless' && mode !== 'second-factor' && mode !== 'confirm')
          throw new AuthError('validation_failed', { issues: [{ field: 'mode', code: 'invalid' }] })
        return auth.passkeys.authenticationOptions(req, { mode })
      },
    },
    {
      method: 'POST',
      path: '/passkeys/authenticate',
      feature: 'passkeys',
      handle: ({ req, body }) =>
        auth.passkeys.authenticate(req, { response: body['response'], remember: body['remember'] }),
    },
    { method: 'GET', path: '/teams', feature: 'teams', handle: ({ req }) => auth.teams.list(req) },
    {
      method: 'POST',
      path: '/teams',
      feature: 'teams',
      handle: ({ req, body }) => auth.teams.create(req, { name: body['name'], slug: body['slug'] }),
    },
    {
      method: 'POST',
      path: '/teams/:team/switch',
      feature: 'teams',
      handle: ({ req, params }) => auth.teams.switch(req, { teamId: params['team'] }),
    },
    {
      method: 'POST',
      path: '/teams/:team/invitations',
      feature: 'teams',
      handle: ({ req, params, body }) =>
        auth.teams.invite(req, {
          teamId: params['team'],
          email: body['email'],
          role: body['role'],
        }),
    },
    {
      method: 'GET',
      path: '/teams/:team/invitations',
      feature: 'teams',
      handle: ({ req, params }) => auth.teams.invitations(req, { teamId: params['team'] }),
    },
    {
      method: 'DELETE',
      path: '/teams/:team/invitations/:invitation',
      feature: 'teams',
      handle: async ({ req, params }) =>
        await auth.teams.revokeInvitation(req, {
          teamId: params['team'],
          invitationId: params['invitation'],
        }),
    },
    {
      method: 'POST',
      path: '/team-invitations/accept',
      feature: 'teams',
      handle: ({ req, body }) => auth.teams.accept(req, { token: body['token'] }),
    },
    {
      // The mailed link (B-06). Opening it only SHOWS a page, like the verification link: mail
      // scanners fetch every URL in a mail, and joining a team must take the invitee's click.
      method: 'GET',
      path: '/team-invitations/:token',
      feature: 'teams',
      handle: async ({ req, request }) =>
        invitationPage(
          request,
          mountPath,
          (await auth.state(req)) !== null,
          formToken(request),
          auth.config.appUrl,
        ),
    },
    {
      // The page's button (a form post, answered with a page) or an API call (answered with the
      // team as JSON). Same checks as `/team-invitations/accept`.
      method: 'POST',
      path: '/team-invitations/:token',
      feature: 'teams',
      form: true,
      handle: async ({ req, params, request }) => {
        if (!wantsHtml(request)) return await auth.teams.accept(req, { token: params['token'] })
        try {
          const team = await auth.teams.accept(req, { token: params['token'] })
          return htmlPage(
            200,
            `You joined ${team.name}`,
            `<p><a href="${escapeHtml(auth.config.appUrl)}/">Continue</a></p>`,
          )
        } catch (error) {
          if (!(error instanceof AuthError)) throw error
          return htmlPage(error.status, AUTH_MESSAGES[error.code], '')
        }
      },
    },
    {
      method: 'GET',
      path: '/teams/:team/members',
      feature: 'teams',
      handle: ({ req, params }) => auth.teams.members(req, { teamId: params['team'] }),
    },
    {
      method: 'PUT',
      path: '/teams/:team/members/:user',
      feature: 'teams',
      handle: async ({ req, params, body }) =>
        await auth.teams.changeRole(req, {
          teamId: params['team'],
          userId: params['user'],
          role: body['role'],
        }),
    },
    {
      method: 'DELETE',
      path: '/teams/:team/members/:user',
      feature: 'teams',
      handle: async ({ req, params }) =>
        await auth.teams.removeMember(req, { teamId: params['team'], userId: params['user'] }),
    },
    {
      method: 'POST',
      path: '/impersonate/:user',
      feature: 'impersonation',
      handle: async ({ req, params }) =>
        await auth.impersonation.start(req, { userId: params['user'] }),
    },
    {
      method: 'DELETE',
      path: '/impersonate',
      feature: 'impersonation',
      handle: async ({ req }) => await auth.impersonation.stop(req),
    },
  ]
}

function match(pattern: string, path: string): Record<string, string> | undefined {
  const a = pattern.split('/')
  const b = path.split('/')
  if (a.length !== b.length) return undefined
  const params: Record<string, string> = {}
  for (let i = 0; i < a.length; i++) {
    const p = a[i] ?? ''
    const v = b[i] ?? ''
    if (p.startsWith(':')) {
      if (v.length === 0 || v.length > 200) return undefined
      // Malformed percent-encoding (`%E0%A4%A`, a bare `%`) makes decodeURIComponent THROW, and
      // matching runs before the handler's try block: treat it as "no route" (the plain 404).
      try {
        params[p.slice(1)] = decodeURIComponent(v)
      } catch {
        return undefined
      }
    } else if (p !== v) return undefined
  }
  return params
}

async function readJson(request: Request, form = false): Promise<Json> {
  if (request.method === 'GET') return {}
  const length = Number(request.headers.get('content-length') ?? '0')
  if (length > MAX_BODY)
    throw new AuthError('validation_failed', { issues: [{ field: 'body', code: 'too_large' }] })
  const text = await request.text()
  if (text.length === 0) return {}
  if (text.length > MAX_BODY)
    throw new AuthError('validation_failed', { issues: [{ field: 'body', code: 'too_large' }] })
  const type = (request.headers.get('content-type') ?? '').toLowerCase()
  // A page's own form: its fields (the CSRF token the host app checked) are not ours to read.
  if (form && type.startsWith('application/x-www-form-urlencoded')) return {}
  if (!type.startsWith('application/json'))
    throw new AuthError('validation_failed', { issues: [{ field: 'body', code: 'json_required' }] })
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new AuthError('validation_failed', { issues: [{ field: 'body', code: 'invalid_json' }] })
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))
    throw new AuthError('validation_failed', {
      issues: [{ field: 'body', code: 'object_required' }],
    })
  return parsed as Json
}

/** Unsafe cookie requests must come from the app itself (exact origin; never `same-site`/`null`). */
function sameOrigin(request: Request, appUrl: string): boolean {
  const site = request.headers.get('sec-fetch-site')
  if (site === 'same-origin') return true
  if (site !== null && site !== 'none') return false
  return request.headers.get('origin') === appUrl
}

/** Options for {@link createAuthHandler}. */
/** One engine route as data: what {@link listAuthRoutes} returns. */
export interface AuthRouteInfo {
  readonly method: Route['method']
  /** The path pattern under the auth prefix (`:name` marks a parameter). */
  readonly path: string
  /** The feature that must be on for the route to exist (none: always there). */
  readonly feature?: keyof AuthFeatures
}

/**
 * Every route the engine can serve, whether or not its feature is on: for tooling and for tests
 * that check a switched-off feature leaves no route behind.
 *
 * @example
 * listAuthRoutes(auth).filter((r) => r.feature === 'teams').map((r) => r.path)
 */
export function listAuthRoutes(auth: Auth): readonly AuthRouteInfo[] {
  return Object.freeze(
    routes(auth).map((r) =>
      Object.freeze({
        method: r.method,
        path: r.path,
        ...(r.feature !== undefined ? { feature: r.feature } : {}),
      }),
    ),
  )
}

export interface AuthHandlerOptions {
  /** Called for every unexpected (non-`AuthError`) failure, with the route path only. */
  readonly onError?: (route: string, error: unknown) => void
  /**
   * Features whose routes this handler never serves, even while the feature is on in the config
   * (their paths get the plain 404). The app provider passes `['teams']` when tenancy is off:
   * the engine keeps its team services, but no team route is reachable over HTTP.
   *
   * @example
   * createAuthHandler(auth, { withoutFeatures: ['teams'] })
   */
  readonly withoutFeatures?: readonly (keyof AuthFeatures)[]
  /**
   * Where the handler is mounted when the caller strips that prefix before calling it (the app
   * provider passes `{api}/auth`, for example `/api/auth`). Used for URLs the engine writes into
   * its own pages, such as the email-verification form's action. Default `''` (the handler sees
   * the full path, as with the `/node` and `/hono` adapters).
   *
   * @example
   * createAuthHandler(auth, { mountPath: '/api/auth' })
   */
  readonly mountPath?: string
  /**
   * Renders an engine error as the response (default: a plain RFC 9457 problem with the engine's
   * English titles). The app provider passes the framework's problem renderer, so auth's errors
   * have the same shape as every other API error (`type` URI, catalog title, `instance`,
   * `traceId`; B-07). Set-Cookie headers the engine wrote are added afterwards either way.
   *
   * @example
   * createAuthHandler(auth, { renderError: (error, request) => myProblem(error, request) })
   */
  readonly renderError?: (error: AuthError, request: Request) => Response
  /**
   * The host app's CSRF token for this request, put into the forms of the engine's own pages
   * (the invitation page's button) as `_token`. Default: none (the `/node` and `/hono` adapters
   * have no CSRF token; their origin check covers the form).
   *
   * @example
   * createAuthHandler(auth, { formToken: (request) => readXsrfCookie(request) })
   */
  readonly formToken?: (request: Request) => string | undefined
}

/**
 * Build the Fetch handler. `ip` must be the client address resolved by the server from the socket
 * peer and trusted proxies (`node.ts` does this).
 *
 * @example
 * ```ts
 * const handle = createAuthHandler(auth)
 * const response = await handle(request, { ip: '203.0.113.7' })
 * ```
 */
export function createAuthHandler(
  auth: Auth,
  options: AuthHandlerOptions = {},
): (request: Request, info: { readonly ip: string | undefined }) => Promise<Response> {
  const without = new Set(options.withoutFeatures ?? [])
  const mountPath = (options.mountPath ?? '').replace(/\/+$/, '')
  const formToken = options.formToken ?? (() => undefined)
  const render = options.renderError ?? ((error: AuthError) => problem(error))
  const table = routes(auth, { mountPath, formToken }).filter(
    (r) => r.feature === undefined || (auth.config.features[r.feature] && !without.has(r.feature)),
  )
  const secure = auth.config.secureCookies
  return async (request, info) => {
    const url = new URL(request.url)
    let route: Route | undefined
    let params: Record<string, string> | undefined
    for (const r of table) {
      if (r.method !== request.method) continue
      params = match(r.path, url.pathname)
      if (params) {
        route = r
        break
      }
    }
    // The one 404 every unknown or disabled path gets (byte for byte the same).
    if (!route || !params) return render(new AuthError('not_found'), request)
    const jar = fetchCookieJar(request, { secure })
    const req: AuthRequest = {
      cookies: jar,
      ip: info.ip,
      userAgent: request.headers.get('user-agent') ?? undefined,
    }
    let response: Response
    try {
      if (
        route.bearer !== true &&
        route.method !== 'GET' &&
        !sameOrigin(request, auth.config.appUrl)
      )
        throw new AuthError('forbidden')
      const body = await readJson(request, route.form === true)
      const result = await route.handle({ req, body, params, query: url.searchParams, request })
      response =
        result instanceof Response
          ? result
          : new Response(result === undefined ? null : JSON.stringify(result), {
              status: result === undefined ? 204 : 200,
              headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
            })
    } catch (error) {
      if (error instanceof AuthError) response = render(error, request)
      else {
        options.onError?.(route.path, error)
        response = render(new AuthError('internal_error'), request)
      }
    }
    jar.applyTo(response.headers)
    return response
  }
}
