/**
 * One error shape for every auth answer in a Strutvane app (B-07).
 *
 * Auth answers its own endpoints from the framework's `http.onRequest` hook, so the framework's
 * error handler never sees those errors. Before 0.5.3 they came out in two shapes: the engine's
 * (`type: about:blank`, English sentence titles, no `instance`) and core's bare `toProblem`
 * (no `instance`, no `traceId`). Both now go through {@link createProblemRenderer}, which builds
 * the body with the framework's own `toProblem`, error registry and message catalogs, exactly as
 * the framework renders a CRUD error: `type` URI, catalog title, `status`, `code`, `detail` when a
 * catalog has one, `instance` (the path), `issues` + `fieldErrors` for field problems, and
 * `traceId` when the framework passes the request id to the hook (`HttpRequestHookPayload`
 * `requestId`). Every answer also carries `X-Request-Id`, which the framework adds itself.
 *
 * Why not throw from the hook and let the framework render it: a thrown hook error skips
 * `http.onResponse` (request logs would lose every failed sign-in) and drops the Set-Cookie
 * headers some failures must carry (a pending two-factor sign-in, clearing a stale cookie).
 *
 * @module
 */
import {
  type ErrorRegistry,
  fieldErrorsFrom,
  formatMessage,
  type Messages,
  negotiateLocale,
  renderIssues,
  StrutvaneError,
  toProblem,
} from '@strutvane/framework/core'
import { AuthError } from '../engine/errors.ts'
import { AUTH_ERROR_DETAILS } from '../errors.ts'

/** What a rendered answer is made from. */
export interface ProblemContext {
  readonly request: Request
  /** Headers the answer must keep (Set-Cookie from the engine, Retry-After). */
  readonly headers?: Headers
  /** The framework's request id for this request, when it passed one to the hook. */
  readonly requestId?: string | undefined
  /** The path to report as `instance` (default: the request's own path). */
  readonly instance?: string | undefined
}

/** Renders an auth or framework error as an `application/problem+json` response. */
export type ProblemRenderer = (
  error: StrutvaneError | AuthError,
  context: ProblemContext,
) => Response

/** The request id the framework put on the hook payload, when this framework version does. */
export function hookRequestId(payload: unknown): string | undefined {
  const id = (payload as { readonly requestId?: unknown } | null)?.requestId
  return typeof id === 'string' && id !== '' ? id : undefined
}

/** A secret carried in a path segment: `/team-invitations/<token>` (the mailed link). */
const SECRET_SEGMENT = /(\/team-invitations\/)(?!accept(?:$|\/))[^/]+/

/**
 * The path to report as a problem's `instance`, with any secret path segment replaced by
 * `{token}`: an invitation token is a path segment of the mailed link, and a problem body is read
 * by clients, logged and shown in support tools, so it must never echo the secret back.
 *
 * @example
 * problemInstance('/api/auth/team-invitations/abc123') // '/api/auth/team-invitations/{token}'
 * problemInstance('/api/auth/team-invitations/accept') // unchanged
 */
export function problemInstance(path: string): string {
  return path.replace(SECRET_SEGMENT, '$1{token}')
}

const isAuthError = (error: StrutvaneError | AuthError): error is AuthError =>
  error instanceof AuthError

/**
 * Build the renderer from the app's error registry and message catalogs (either may be missing in
 * a bare core app: the framework's built-in English then applies).
 *
 * @example
 * ```ts
 * const render = createProblemRenderer({ registry: app.make(ErrorRegistryToken) })
 * return render(new StrutvaneError('forbidden', { status: 403 }), { request })
 * ```
 */
export function createProblemRenderer(options: {
  readonly registry?: ErrorRegistry | undefined
  readonly messages?: Messages | undefined
}): ProblemRenderer {
  const { registry, messages } = options
  return (error, context) => {
    const locale = messages
      ? negotiateLocale(context.request.headers.get('accept-language') ?? undefined, [
          ...messages.locales(),
        ])
      : undefined
    let instance = context.instance
    if (instance === undefined)
      try {
        instance = problemInstance(new URL(context.request.url).pathname)
      } catch {
        instance = undefined
      }
    const retry = isAuthError(error) ? error.retryAfterSeconds : undefined
    const base = isAuthError(error)
      ? new StrutvaneError(error.code, {
          status: error.status,
          ...(retry !== undefined ? { headers: { 'Retry-After': String(retry) } } : {}),
        })
      : error
    let problem: Record<string, unknown> = {
      ...toProblem(base, {
        ...(registry ? { registry } : {}),
        ...(messages ? { messages } : {}),
        ...(locale !== undefined ? { locale } : {}),
        ...(context.requestId !== undefined ? { traceId: context.requestId } : {}),
        ...(instance !== undefined ? { instance } : {}),
      }),
    }
    // Auth's own English detail when no catalog gave one (the app's catalog always wins).
    if (problem['detail'] === undefined && Object.hasOwn(AUTH_ERROR_DETAILS, base.code)) {
      const template = AUTH_ERROR_DETAILS[base.code]
      if (template !== undefined)
        problem = { ...problem, detail: formatMessage(template, base.params).text }
    }
    if (isAuthError(error) && error.issues.length > 0) {
      const lookup = locale !== undefined ? { locale } : {}
      // The app's catalog wins (translations); the engine's English is the fallback.
      const issues = error.issues.map((i) => ({
        path: i.path,
        code: i.code,
        ...(messages?.has(`validation.${i.code}`, lookup) ? {} : { message: i.message }),
      }))
      const rendered = messages
        ? renderIssues(issues, messages, lookup)
        : error.issues.map((i) => ({
            path: [...i.path],
            field: i.field,
            code: i.code,
            message: i.message,
          }))
      problem = { ...problem, issues: rendered, fieldErrors: fieldErrorsFrom(rendered) }
    }
    const headers = new Headers(context.headers)
    headers.set('content-type', 'application/problem+json')
    headers.set('cache-control', 'no-store')
    for (const [name, value] of Object.entries(base.headers)) headers.set(name, value)
    return new Response(JSON.stringify(problem), {
      status: typeof problem['status'] === 'number' ? problem['status'] : 500,
      headers,
    })
  }
}
