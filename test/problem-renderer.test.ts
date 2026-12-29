// B-07: the renderer that gives every auth answer the framework's one problem shape. These pin the
// parts the provider-level tests do not reach: no registry or catalogs (a bare core app), the
// Retry-After header of a rate limit, field issues with and without a translated catalog, and the
// request id the hook payload may or may not carry.
import {
  createErrorRegistry,
  createMessages,
  defineMessages,
  StrutvaneError,
} from '@strutvane/framework/core'
import { describe, expect, test } from 'vitest'
import { AuthError } from '../src/engine/errors.ts'
import { createAuthHandler } from '../src/engine/http/routes.ts'
import type { AuthStore } from '../src/engine/ports/store.ts'
import { memoryAuthStore } from '../src/engine/store/memory.ts'
import { AUTH_ERRORS } from '../src/errors.ts'
import { createProblemRenderer, hookRequestId, problemInstance } from '../src/http/problem.ts'
import { createNativeEngine } from '../src/identity/native.ts'
import { authenticateRequest } from '../src/middleware/core.ts'

const request = (path = '/api/auth/teams', headers: Record<string, string> = {}) =>
  new Request(`http://localhost:3000${path}`, { headers })

const registry = () => {
  const r = createErrorRegistry()
  for (const definition of AUTH_ERRORS) if (!r.get(definition.code)) r.register(definition)
  return r
}

describe('createProblemRenderer', () => {
  test('an engine error: type URI, catalog title (no full stop), status, code, instance, traceId', async () => {
    const render = createProblemRenderer({ registry: registry() })
    const response = render(new AuthError('last_admin'), {
      request: request('/api/auth/teams/x/members/y'),
      requestId: 'req-1',
    })
    expect(response.status).toBe(409)
    expect(response.headers.get('content-type')).toBe('application/problem+json')
    expect(response.headers.get('cache-control')).toBe('no-store')
    const body = (await response.json()) as Record<string, unknown>
    expect(body).toMatchObject({
      status: 409,
      code: 'last_admin',
      title: 'A team needs at least one owner',
      instance: '/api/auth/teams/x/members/y',
      traceId: 'req-1',
    })
    expect(body['type']).not.toBe('about:blank')
  })

  test("origin_not_trusted: auth's English detail with its params; the app catalog wins (A-05)", async () => {
    const error = () =>
      new StrutvaneError('origin_not_trusted', {
        status: 403,
        params: { appOrigin: 'http://localhost:3000' },
      })
    const fallback = createProblemRenderer({ registry: registry() })
    const body = (await fallback(error(), { request: request('/api/auth/sign-in') }).json()) as {
      detail?: string
    }
    expect(body.detail).toContain('Open the app at http://localhost:3000 (APP_URL)')
    expect(body.detail).not.toContain('{appOrigin}')
    // A bare core app (no registry, no catalogs) still gets the detail.
    const bare = (await createProblemRenderer({})(error(), { request: request() }).json()) as {
      detail?: string
    }
    expect(bare.detail).toContain('http://localhost:3000')
    // The app's own catalog replaces it (RFC-0003 layering), in any wording or language.
    const messages = createMessages({
      app: [
        defineMessages('en', { 'errors.origin_not_trusted.detail': 'Use {appOrigin} instead.' }),
      ],
    })
    const own = createProblemRenderer({ registry: registry(), messages })
    const overridden = (await own(error(), { request: request() }).json()) as { detail?: string }
    expect(overridden.detail).toBe('Use http://localhost:3000 instead.')
    // Codes without an auth detail keep having none.
    const plain = (await fallback(new AuthError('last_admin'), { request: request() }).json()) as {
      detail?: string
    }
    expect(plain.detail).toBeUndefined()
  })

  test('every engine code auth answers with has a registered title of its own', () => {
    const r = registry()
    for (const code of [
      'weak_password',
      'email_taken',
      'invalid_code',
      'email_link_other_browser',
      'invalid_signature',
      'signature_expired',
      'password_confirmation_required',
      'last_admin',
      'last_sign_in_method',
    ])
      expect(r.get(code)?.title, code).toMatch(/^[A-Z][^.]*[^.]$/)
  })

  test('a rate limit keeps Retry-After; headers passed in (Set-Cookie) are kept', () => {
    const render = createProblemRenderer({})
    const headers = new Headers({ 'set-cookie': 'a=; Max-Age=0; Path=/' })
    const response = render(new AuthError('rate_limited', { retryAfterSeconds: 42 }), {
      request: request(),
      headers,
    })
    expect(response.status).toBe(429)
    expect(response.headers.get('retry-after')).toBe('42')
    expect(response.headers.getSetCookie()).toEqual(['a=; Max-Age=0; Path=/'])
  })

  test("field issues without catalogs keep the engine's English; with a catalog, the catalog wins", async () => {
    const error = new AuthError('validation_failed', {
      issues: [{ field: 'name', code: 'invalid' }],
    })
    const bare = (await createProblemRenderer({})(error, { request: request() }).json()) as {
      issues: { field: string; code: string; message: string }[]
      fieldErrors: Record<string, unknown>
    }
    expect(bare.issues).toEqual([expect.objectContaining({ field: 'name', code: 'invalid' })])
    expect(bare.issues[0]?.message).toBeTruthy()
    expect(bare.fieldErrors).toHaveProperty('name')

    const messages = createMessages({
      app: [defineMessages('fr', { 'validation.invalid': 'Valeur invalide' })],
    })
    const french = (await createProblemRenderer({ registry: registry(), messages })(error, {
      request: request('/api/auth/teams', { 'accept-language': 'fr' }),
    }).json()) as { issues: { message: string }[] }
    expect(french.issues[0]?.message).toBe('Valeur invalide')
  })

  test('a framework error renders the same way, with its own status', async () => {
    const response = createProblemRenderer({ registry: registry() })(
      new StrutvaneError('forbidden', { status: 403 }),
      { request: request('/api/projects'), instance: '/api/projects' },
    )
    expect(response.status).toBe(403)
    expect(await response.json()).toMatchObject({ code: 'forbidden', instance: '/api/projects' })
  })
})

describe('problemInstance', () => {
  test.each([
    ['/api/auth/team-invitations/abc.DEF-123', '/api/auth/team-invitations/{token}'],
    ['/api/v1/auth/team-invitations/x/y', '/api/v1/auth/team-invitations/{token}/y'],
    ['/api/auth/team-invitations/accept', '/api/auth/team-invitations/accept'],
    ['/api/auth/team-invitations/acceptable', '/api/auth/team-invitations/{token}'],
    ['/api/auth/teams/1/invitations/2', '/api/auth/teams/1/invitations/2'],
    ['/api/projects', '/api/projects'],
  ])('%s → %s', (path, expected) => {
    expect(problemInstance(path)).toBe(expected)
  })

  test('the renderer never echoes an invitation token from the request path', async () => {
    const response = createProblemRenderer({ registry: registry() })(
      new AuthError('invalid_token'),
      {
        request: request('/api/auth/team-invitations/secret-token-value'),
      },
    )
    const text = await response.text()
    expect(text).not.toContain('secret-token-value')
    expect(JSON.parse(text)).toMatchObject({ instance: '/api/auth/team-invitations/{token}' })
  })
})

describe('hookRequestId', () => {
  test.each([
    [{ requestId: 'abc' }, 'abc'],
    [{ requestId: '' }, undefined],
    [{ requestId: 42 }, undefined],
    [{}, undefined],
    [null, undefined],
    [undefined, undefined],
  ])('%j → %s', (payload, expected) => {
    expect(hookRequestId(payload)).toBe(expected)
  })
})

describe('authenticateRequest renderProblem', () => {
  test("refusals go through the given renderer; core's default stays without one", async () => {
    const engine = { authenticate: async () => ({ actor: null, headers: new Headers() }) }
    const seen: string[] = []
    const custom = await authenticateRequest(request('/api/projects'), {
      engine,
      requireAuth: true,
      renderProblem: (error) => {
        seen.push(error.code)
        return new Response('custom', { status: 401 })
      },
    })
    expect(custom.ok).toBe(false)
    expect(seen).toEqual(['unauthenticated'])
    const plain = await authenticateRequest(request('/api/projects'), { engine, requireAuth: true })
    expect(plain.ok ? 0 : plain.response.status).toBe(401)
  })
})

describe('auth never logs an invitation token from the path', () => {
  test('an unexpected failure on /team-invitations/<token> reports the route pattern only', async () => {
    const base = memoryAuthStore()
    // The database goes away after the visitor signed in: every page and accept then fails
    // unexpectedly, which is exactly when the handler reports the route.
    let broken = false
    const store: AuthStore = {
      ...base,
      findSession: async (digest) => {
        if (broken) throw new Error('database unavailable')
        return await base.findSession(digest)
      },
      findInvitationByDigest: async () => {
        throw new Error('database unavailable')
      },
    }
    const APP = 'http://localhost:3000'
    const native = createNativeEngine({
      baseURL: APP,
      store,
      appKey: `base64:${Buffer.alloc(32, 5).toString('base64')}`, // trufflehog:ignore
      config: { features: { teams: true } },
    })
    const password = 'a long enough password for the log test' // trufflehog:ignore
    await native.auth.system.createUser({ name: 'Ada', email: 'ada@acme.test', password })
    const logged: string[] = []
    const handle = createAuthHandler(native.auth, {
      onError: (route, error) => logged.push(`${route} ${String(error)}`),
    })
    const signIn = await handle(
      new Request(`${APP}/login`, {
        method: 'POST',
        headers: { origin: APP, 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@acme.test', password }),
      }),
      { ip: '203.0.113.9' },
    )
    expect(signIn.status).toBe(200)
    const cookie = signIn.headers
      .getSetCookie()
      .map((line) => line.split(';')[0] ?? '')
      .join('; ')
    broken = true
    const secret = 'inv_0123456789abcdefghijklmnopqrstuv'
    for (const method of ['GET', 'POST']) {
      const response = await handle(
        new Request(`${APP}/team-invitations/${secret}`, {
          method,
          headers: {
            accept: 'application/json',
            'content-type': 'application/json',
            origin: APP,
            cookie,
          },
          ...(method === 'POST' ? { body: '{}' } : {}),
        }),
        { ip: '203.0.113.9' },
      )
      expect(response.status, method).toBe(500)
      expect(await response.text()).not.toContain(secret)
    }
    expect(logged).toHaveLength(2)
    for (const line of logged) {
      expect(line).toContain('/team-invitations/:token')
      expect(line).not.toContain(secret)
    }
  })
})
