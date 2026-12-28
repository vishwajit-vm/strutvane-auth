// Framework 0.5 also compares the `Origin` header on cookie-carrying writes (its CSRF check runs
// before the `http.onRequest` hook, so it covers auth's endpoints too). These tests drive the
// whole pipeline (`app.handle`) to pin down how that check and `auth.trustedOrigins` combine:
// - signing in sends no session cookie yet, so only auth's own `trustedOrigins` decides;
// - every later write (sign-out, team endpoints, the app's API) carries the cookie, so its origin
//   must also be one of the framework's trusted CSRF origins (`validateCsrfTokens({ origins })`).
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Application, defineConfig } from '@strutvane/framework'
import { afterEach, describe, expect, test } from 'vitest'
import { createAuthProvider } from '../src/provider.ts'

const APP = 'http://localhost:3000'
const SPA = 'https://spa.example.com'
const ADMIN = { email: 'admin@app.test', password: 'seed-admin-password-for-tests-only' }

const dirs: string[] = []
const apps: { shutdown(): Promise<unknown> }[] = []
afterEach(async () => {
  for (const app of apps.splice(0)) await app.shutdown()
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

async function boot(csrfOrigins: readonly string[], options: { readonly teams?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-csrf-'))
  dirs.push(root)
  // The app as the skeleton builds it (bootstrap/app.ts), with auth's provider and, when given,
  // the framework's trusted CSRF origins.
  const app = Application.configure({ basePath: root, env: { APP_ENV: 'testing' } })
    .withConfig({
      app: defineConfig(() => ({
        env: 'testing',
        url: APP,
        key: `base64:${randomBytes(32).toString('base64')}`,
      })),
      auth: defineConfig(() => ({
        seedAdmin: { ...ADMIN, role: 'admin' },
        trustedOrigins: [SPA],
        ...(options.teams === true ? { registration: true } : {}),
      })),
      ...(options.teams === true ? { tenancy: defineConfig(() => ({ enabled: true })) } : {}),
    })
    .withProviders([createAuthProvider()])
    .withRouting({ apiPrefix: '/api' })
    .withMiddleware((m) => {
      if (csrfOrigins.length > 0) m.validateCsrfTokens({ origins: [...csrfOrigins] })
    })
    .create()
  await app.boot()
  apps.push(app)
  const send = (path: string, headers: Record<string, string>, body?: unknown) =>
    app.handle(
      new Request(`${APP}${path}`, {
        method: 'POST',
        headers: {
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...headers,
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    )
  return { app, send }
}

/** The `name=value` pairs of every `Set-Cookie`, as a browser would send them back. */
function cookiesOf(response: Response): Map<string, string> {
  const jar = new Map<string, string>()
  for (const line of response.headers.getSetCookie()) {
    const pair = line.split(';')[0] ?? ''
    const at = pair.indexOf('=')
    if (at > 0) jar.set(pair.slice(0, at), pair.slice(at + 1))
  }
  return jar
}

/** Sign in from the SPA and return what its next write sends: the cookies and the XSRF token. */
async function signedInFromSpa(send: Awaited<ReturnType<typeof boot>>['send']) {
  const signIn = await send('/api/auth/sign-in', { origin: SPA }, ADMIN)
  expect(signIn.status).toBe(200)
  const jar = cookiesOf(signIn)
  const xsrf = jar.get('XSRF-TOKEN')
  expect(xsrf, 'the framework hands the CSRF token over in the XSRF-TOKEN cookie').toBeDefined()
  return {
    cookie: [...jar].map(([name, value]) => `${name}=${value}`).join('; '),
    'x-xsrf-token': decodeURIComponent(xsrf ?? ''),
  }
}

describe('auth.trustedOrigins and the framework CSRF origins (framework 0.5)', () => {
  test('an origin only in auth.trustedOrigins can sign in, but its signed-in writes get 419', async () => {
    const { send } = await boot([])
    const credentials = await signedInFromSpa(send)
    const signOut = await send('/api/auth/sign-out', { origin: SPA, ...credentials })
    expect(signOut.status).toBe(419)
    expect(((await signOut.json()) as { code?: string }).code).toBe('csrf_token_mismatch')
    // The same request from the app's own origin passes, so it is the origin that was refused.
    const own = await send('/api/auth/sign-out', { origin: APP, ...credentials })
    expect(own.status).toBe(204)
  })

  test('listed in both, the SPA signs in and signs out', async () => {
    const { send } = await boot([SPA])
    const credentials = await signedInFromSpa(send)
    const signOut = await send('/api/auth/sign-out', { origin: SPA, ...credentials })
    expect(signOut.status).toBe(204)
  })

  test('a framework CSRF origin alone does not open sign-in: auth still refuses it', async () => {
    const { send } = await boot(['https://other.example.com'])
    const signIn = await send('/api/auth/sign-in', { origin: 'https://other.example.com' }, ADMIN)
    expect(signIn.status).toBe(403)
  })
})

describe("the invitation page's form is covered by the framework's CSRF token check", () => {
  // The page's button posts a urlencoded form carrying `_token` (the XSRF-TOKEN cookie's value).
  // The framework's CSRF check runs before auth's hook and verifies `_token` on every write that
  // carries the session cookie; the same-origin check in auth is the second guard.
  test('a form post without _token gets 419; with the page token it reaches auth', async () => {
    const { app, send } = await boot([], { teams: true })
    const signIn = await send('/api/auth/login', { origin: APP }, ADMIN)
    expect(signIn.status).toBe(200)
    const jar = cookiesOf(signIn)
    const cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ')
    const xsrf = decodeURIComponent(jar.get('XSRF-TOKEN') ?? '')
    expect(xsrf).not.toBe('')
    const path = '/api/auth/team-invitations/inv_0123456789abcdefghijklmnopqrstuvwxyz'
    // The page (GET) carries the token in its form.
    const page = await app.handle(
      new Request(`${APP}${path}`, { headers: { cookie, accept: 'text/html' } }),
    )
    expect(page.status).toBe(200)
    const field = /name="_token" value="([^"]*)"/.exec(await page.text())?.[1]
    expect(field).toBe(xsrf)
    const post = (body: string) =>
      app.handle(
        new Request(`${APP}${path}`, {
          method: 'POST',
          headers: {
            cookie,
            origin: APP,
            accept: 'text/html',
            'content-type': 'application/x-www-form-urlencoded',
          },
          body,
        }),
      )
    expect((await post('')).status).toBe(419)
    expect((await post('_token=forged-token-value-1234567890')).status).toBe(419)
    // With the page's token the framework lets it through: auth answers with its page (an unknown
    // invitation), not the framework's 419.
    const accepted = await post(`_token=${encodeURIComponent(xsrf)}`)
    expect(accepted.status).not.toBe(419)
    expect(await accepted.text()).toContain('This link or token is invalid or has expired.')
  })
})
