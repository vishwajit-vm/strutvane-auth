// Personal access tokens on the app's routes, through the provider's `http.onRequest` hook (as the
// framework drives it): a bearer token authenticates every route, never falls back to the cookie,
// and is held to its abilities. Before 2026-12-02 a valid token was only accepted by the auth API's
// own `/api/me` route; every other route saw an anonymous caller.
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { Actor } from '@strutvane/framework/contracts'
import { createApp, HooksToken, PermissionProviderToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, test } from 'vitest'
import { intersectAbilities } from '../src/engine/services/tokens.ts'
import { createAuthProvider } from '../src/provider.ts'

const AUTH_SRC = pathToFileURL(resolve(import.meta.dirname, '../src/index.ts')).href
const ADMIN_PASSWORD = 'seed-admin-password-for-tests-only' // trufflehog:ignore
const BASE = 'http://localhost:3000'
const dirs: string[] = []
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

const POLICY = `import { definePolicy, defineSchema } from '${AUTH_SRC}'
const schema = defineSchema({ table: 'invoices', columns: { id: { column: 'id', type: 'uuid' } } })
export default definePolicy('invoice', { schema }, ({ allow }) => {
  allow(['viewAny', 'view'], { role: ['member', 'admin'] })
  allow('create', { role: 'admin' })
})
`

interface HookResult {
  readonly actor: Actor | null
  readonly response?: Response
}

async function boot() {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-token-'))
  dirs.push(root)
  await mkdir(join(root, 'app', 'policies'), { recursive: true })
  await writeFile(join(root, 'app', 'policies', 'invoice.policy.ts'), POLICY)
  const app = createApp({
    config: {
      app: { root, url: BASE },
      auth: {
        features: { apiTokens: true },
        tokens: { abilities: ['*'] },
        seedAdmin: { email: 'admin@app.test', password: ADMIN_PASSWORD, role: 'admin' },
      },
    },
    providers: [createAuthProvider()],
  })
  await app.boot()
  const hooks = app.make(HooksToken)
  const send = async (
    method: string,
    path: string,
    init: { body?: unknown; cookie?: string; authorization?: string } = {},
  ): Promise<HookResult> => {
    const headers = new Headers({ origin: BASE })
    if (init.body !== undefined) headers.set('content-type', 'application/json')
    if (init.cookie) headers.set('cookie', init.cookie)
    if (init.authorization) headers.set('authorization', init.authorization)
    const request = new Request(`${BASE}${path}`, {
      method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    })
    return (await hooks.run('http.onRequest', {
      request,
      actor: null,
      tenant: undefined,
      clientAddress: '127.0.0.1',
    })) as HookResult
  }
  const signIn = async (): Promise<string> => {
    const result = await send('POST', '/api/auth/sign-in', {
      body: { email: 'admin@app.test', password: ADMIN_PASSWORD },
    })
    expect(result.response?.status).toBe(200)
    return (result.response?.headers.getSetCookie() ?? []).map((c) => c.split(';')[0]).join('; ')
  }
  /** Mint a token as the signed-in admin (step-up first, as the engine requires). */
  const mint = async (cookie: string, abilities?: readonly string[]): Promise<string> => {
    const confirmed = await send('POST', '/api/auth/user/confirm-password', {
      cookie,
      body: { password: ADMIN_PASSWORD },
    })
    expect(confirmed.response?.status).toBeLessThan(300)
    const created = await send('POST', '/api/auth/user/api-tokens', {
      cookie,
      body: { name: 'cli', ...(abilities ? { abilities } : {}) },
    })
    if (created.response?.status !== 200) throw new Error('the token was not created')
    const { plainText } = (await created.response.json()) as { plainText: string }
    return plainText
  }
  return { app, send, signIn, mint }
}

describe('personal access tokens on app routes', () => {
  test('a token with every ability authenticates any route as its user (no cookie needed)', async () => {
    const { send, signIn, mint } = await boot()
    const token = await mint(await signIn())
    const result = await send('GET', '/api/invoices', { authorization: `Bearer ${token}` })
    expect(result.response).toBeUndefined()
    expect(result.actor?.type).toBe('user')
    expect(result.actor?.roles).toEqual(['admin'])
    expect(result.actor?.attrs['tokenAbilities']).toEqual(['*'])
    // Never as `permissions`: in auth's policies those are grants, not a ceiling.
    expect(result.actor?.permissions).toBeUndefined()
    // The scheme is case-insensitive (RFC 6750).
    const lower = await send('GET', '/api/invoices', { authorization: `bearer ${token}` })
    expect(lower.actor?.id).toBe(result.actor?.id)
  })

  test('a missing, wrong or revoked token is nobody, and never falls back to the cookie', async () => {
    const { send, signIn, mint } = await boot()
    const cookie = await signIn()
    const token = await mint(cookie)
    for (const authorization of [
      'Bearer svp_not-a-token',
      `Bearer ${token}x`,
      'Bearer',
      `Bearer ${token.replace('svp_', 'xyz_')}`,
    ]) {
      const result = await send('GET', '/api/invoices', { cookie, authorization })
      expect(result.actor, authorization).toBeNull()
    }
    // The same cookie alone is a signed-in session.
    expect((await send('GET', '/api/invoices', { cookie })).actor?.type).toBe('user')
  })

  test('a token limited to some abilities is refused on app routes (fail closed)', async () => {
    const { send, signIn, mint } = await boot()
    const token = await mint(await signIn(), ['invoice.viewAny'])
    const result = await send('GET', '/api/invoices', { authorization: `Bearer ${token}` })
    expect(result.response?.status).toBe(403)
    const problem = (await result.response?.json()) as { code?: string }
    expect(problem.code).toBe('insufficient_token_ability')
    // The auth API's own token route still answers for it.
    const me = await send('GET', '/api/auth/api/me', { authorization: `Bearer ${token}` })
    expect(me.response?.status).toBe(200)
  })

  test('the PermissionProvider holds a token actor to its abilities on top of the policy', async () => {
    const { app } = await boot()
    const permissions = app.make(PermissionProviderToken)
    const admin = (abilities?: readonly string[]): Actor => ({
      id: '1',
      type: 'user',
      roles: ['admin'],
      attrs: abilities ? { tokenAbilities: abilities } : {},
    })
    // A session (no token abilities): the policy alone decides.
    expect((await permissions.can(admin(), 'invoice.create')).allowed).toBe(true)
    // `*` changes nothing; a resource wildcard covers that resource only.
    expect((await permissions.can(admin(['*']), 'invoice.create')).allowed).toBe(true)
    expect((await permissions.can(admin(['invoice.*']), 'invoice.create')).allowed).toBe(true)
    // A missing ability refuses even what the policy allows, and says why.
    const refused = await permissions.can(admin(['invoice.viewAny']), 'invoice.create')
    expect(refused).toEqual({ allowed: false, reason: 'default-deny:token-ability' })
    expect((await permissions.can(admin([]), 'invoice.viewAny')).allowed).toBe(false)
    // A malformed value can only refuse.
    const odd: Actor = { id: '1', type: 'user', roles: ['admin'], attrs: { tokenAbilities: '*' } }
    expect((await permissions.can(odd, 'invoice.viewAny')).allowed).toBe(false)
    // An ability never widens the policy: a token with `*` of a user without a role gets nothing.
    const nobody: Actor = { id: '2', type: 'user', roles: [], attrs: { tokenAbilities: ['*'] } }
    expect((await permissions.can(nobody, 'invoice.viewAny')).allowed).toBe(false)
    // Lists fail closed the same way.
    expect(
      await permissions.filterFor(admin(['customer.*']), 'invoice.viewAny', 'invoice'),
    ).toEqual({ op: 'false' })
    expect(
      await permissions.filterFor(admin(['invoice.viewAny']), 'invoice.viewAny', 'invoice'),
    ).not.toEqual({ op: 'false' })
  })
})

describe('intersectAbilities', () => {
  test('keeps exactly what both lists grant, the narrower pattern of each pair', () => {
    expect(intersectAbilities(['*'], ['post.*', 'user.view'])).toEqual(['post.*', 'user.view'])
    expect(intersectAbilities(['post.*'], ['*'])).toEqual(['post.*'])
    expect(intersectAbilities(['post.*'], ['post.view', 'user.*'])).toEqual(['post.view'])
    expect(intersectAbilities(['post.view'], ['user.*'])).toEqual([])
    expect(intersectAbilities([], ['*'])).toEqual([])
  })
})
