// The team API of a teams app, driven through the provider's `http.onRequest` hook as the
// framework drives it (acceptance run of 2026-12-15, defects B-05, B-06, B-07, B-09, B-19):
// owners list and revoke pending invitations; the mailed link opens a page that works without any
// front end; every auth error has the framework's one problem shape; a personal access token acts
// in one of its user's teams with `X-Tenant-Id`, and never in anyone else's.
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Actor } from '@strutvane/framework/contracts'
import { createApp, HooksToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, test, vi } from 'vitest'
import type { AuthMail } from '../src/engine/ports/mailer.ts'
import { createAuthProvider } from '../src/provider.ts'
import { AuthMailerToken } from '../src/tokens.ts'

const BASE = 'http://localhost:3000'
const PASSWORD = 'a-long-enough-test-password' // trufflehog:ignore
const dirs: string[] = []
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

interface HookResult {
  readonly actor: Actor | null
  readonly tenant?: { readonly id: string } | undefined
  readonly response?: Response
}

interface SendInit {
  readonly body?: unknown
  readonly form?: string
  readonly cookie?: string
  readonly authorization?: string
  readonly tenant?: string
  readonly accept?: string
  readonly requestId?: string
  readonly origin?: string
  readonly site?: string
}

/** A browser-like client: keeps its cookies (session, XSRF) across requests. */
class Client {
  readonly jar = new Map<string, string>()
  get cookie(): string {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ')
  }
  keep(response: Response | undefined): void {
    for (const line of response?.headers.getSetCookie() ?? []) {
      const [pair = ''] = line.split(';')
      const at = pair.indexOf('=')
      const name = pair.slice(0, at)
      const value = pair.slice(at + 1)
      if (value === '' || /max-age=0/i.test(line)) this.jar.delete(name)
      else this.jar.set(name, value)
    }
  }
}

async function boot() {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-teams-api-'))
  dirs.push(root)
  const mails: AuthMail[] = []
  const app = createApp({
    config: {
      app: { root, url: BASE },
      auth: {
        registration: true,
        features: { apiTokens: true },
        tokens: { abilities: ['*'] },
        roles: { member: { scope: 'tenant', permissions: [] } },
      },
      tenancy: { enabled: true },
    },
    providers: [createAuthProvider()],
  })
  app.container.value(AuthMailerToken, { send: async (m: AuthMail) => void mails.push(m) })
  await app.boot()
  const hooks = app.make(HooksToken)

  const send = async (
    method: string,
    path: string,
    init: SendInit = {},
    client?: Client,
  ): Promise<HookResult> => {
    const headers = new Headers({
      origin: init.origin ?? BASE,
      'sec-fetch-site': init.site ?? 'same-origin',
    })
    if (init.body !== undefined) headers.set('content-type', 'application/json')
    if (init.form !== undefined) headers.set('content-type', 'application/x-www-form-urlencoded')
    const cookie = init.cookie ?? client?.cookie
    if (cookie) headers.set('cookie', cookie)
    if (init.authorization) headers.set('authorization', init.authorization)
    if (init.tenant) headers.set('x-tenant-id', init.tenant)
    if (init.accept) headers.set('accept', init.accept)
    const request = new Request(`${BASE}${path}`, {
      method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      ...(init.form !== undefined ? { body: init.form } : {}),
    })
    const out = (await hooks.run('http.onRequest', {
      request,
      actor: null,
      tenant: undefined,
      clientAddress: '203.0.113.7',
      ...(init.requestId !== undefined ? { requestId: init.requestId } : {}),
    })) as HookResult
    client?.keep(out.response)
    return out
  }

  /** Register (a personal team comes with it) and keep the session in a client. */
  const register = async (email: string): Promise<Client> => {
    const client = new Client()
    const r = await send(
      'POST',
      '/api/auth/sign-up',
      { body: { email, password: PASSWORD, name: email } },
      client,
    )
    expect(r.response?.status, email).toBe(201)
    return client
  }

  const createTeam = async (client: Client, name: string, slug?: string) => {
    const r = await send(
      'POST',
      '/api/auth/teams',
      { body: { name, ...(slug ? { slug } : {}) } },
      client,
    )
    expect(r.response?.status).toBe(200)
    return (await jsonOf(r)) as { id: string; name: string; slug: string; role: string }
  }

  const invite = async (client: Client, teamId: string, email: string, role = 'member') => {
    const r = await send(
      'POST',
      `/api/auth/teams/${teamId}/invitations`,
      { body: { email, role } },
      client,
    )
    expect(r.response?.status).toBe(200)
    // Mail goes out in the background (the answer never waits for, or reveals, delivery).
    const mail = await vi.waitFor(() => {
      const found = mails.filter((m) => m.kind === 'team-invitation' && m.to === email).at(-1)
      if (!found) throw new Error(`no invitation mail to ${email} yet`)
      return found
    })
    if (mail?.kind !== 'team-invitation') throw new Error(`no invitation mail to ${email}`)
    const id = ((await jsonOf(r)) as { id: string }).id
    return { id, url: mail.url, token: mail.url.split('/').at(-1) ?? '' }
  }

  const mint = async (client: Client): Promise<string> => {
    const confirmed = await send(
      'POST',
      '/api/auth/user/confirm-password',
      { body: { password: PASSWORD } },
      client,
    )
    expect(confirmed.response?.status).toBeLessThan(300)
    const created = await send(
      'POST',
      '/api/auth/user/api-tokens',
      { body: { name: 'cli' } },
      client,
    )
    expect(created.response?.status).toBe(200)
    return ((await jsonOf(created)) as { plainText: string }).plainText
  }

  return { app, send, register, createTeam, invite, mint, mails }
}

/** The JSON body of an answer (fails the test when there is no answer). */
const jsonOf = async (r: HookResult): Promise<unknown> => {
  if (!r.response) throw new Error('no answer from the auth provider')
  return r.response.json()
}

const problemOf = async (r: HookResult) => {
  expect(r.response?.headers.get('content-type')).toBe('application/problem+json')
  return (await jsonOf(r)) as Record<string, unknown>
}

describe('B-05: owners list and revoke pending invitations over the API', () => {
  test('GET lists them without tokens; DELETE revokes and the link stops working', async () => {
    const { send, register, createTeam, invite } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const sent = await invite(ada, acme.id, 'zed@mail.test')

    const listed = await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)
    expect(listed.response?.status).toBe(200)
    const body = await listed.response?.text()
    expect(JSON.parse(body ?? '')).toEqual([
      { id: sent.id, email: 'zed@mail.test', role: 'member', expiresAt: expect.any(Number) },
    ])
    expect(body).not.toContain(sent.token)

    const revoked = await send(
      'DELETE',
      `/api/auth/teams/${acme.id}/invitations/${sent.id}`,
      {},
      ada,
    )
    expect(revoked.response?.status).toBe(204)
    const again = await send('DELETE', `/api/auth/teams/${acme.id}/invitations/${sent.id}`, {}, ada)
    expect(again.response?.status).toBe(404)
    expect(
      (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.status,
    ).toBe(200)

    const zed = await register('zed@mail.test')
    const accept = await send(
      'POST',
      '/api/auth/team-invitations/accept',
      { body: { token: sent.token } },
      zed,
    )
    expect(accept.response?.status).toBe(422)
    expect((await problemOf(accept))['code']).toBe('invalid_token')
  })

  test("attack: another team's owner, a member, a token and an anonymous caller get nothing", async () => {
    const { send, register, createTeam, invite, mint } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const sent = await invite(ada, acme.id, 'zed@mail.test')
    const bob = await register('bob@globex.test')
    const globex = await createTeam(bob, 'Globex')

    // Bob owns Globex, not Acme: the same answer as for a team that does not exist.
    const list = await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, bob)
    const unknown = await send(
      'GET',
      '/api/auth/teams/0190f2a0-0000-7000-8000-00000000000a/invitations',
      {},
      bob,
    )
    expect(list.response?.status).toBe(404)
    const { instance: a, ...listBody } = await problemOf(list)
    const { instance: b, ...unknownBody } = await problemOf(unknown)
    expect(listBody).toEqual(unknownBody)
    expect([a, b]).not.toContain(undefined)
    // Acme's invitation id under Bob's own team path is unknown there, and stays pending.
    const cross = await send(
      'DELETE',
      `/api/auth/teams/${globex.id}/invitations/${sent.id}`,
      {},
      bob,
    )
    expect(cross.response?.status).toBe(404)
    const direct = await send(
      'DELETE',
      `/api/auth/teams/${acme.id}/invitations/${sent.id}`,
      {},
      bob,
    )
    expect(direct.response?.status).toBe(404)
    const still = await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)
    expect(await jsonOf(still)).toHaveLength(1)

    // A plain member of Acme may not see who else is invited.
    const vic = await register('vic@acme.test')
    const vicInvite = await invite(ada, acme.id, 'vic@acme.test')
    await send(
      'POST',
      '/api/auth/team-invitations/accept',
      { body: { token: vicInvite.token } },
      vic,
    )
    expect(
      (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, vic)).response?.status,
    ).toBe(403)

    // The owner's own API token cannot manage invitations (team management is session-only).
    const token = await mint(ada)
    const byToken = await send('GET', `/api/auth/teams/${acme.id}/invitations`, {
      authorization: `Bearer ${token}`,
      cookie: '',
    })
    expect(byToken.response?.status).toBe(401)
    const anonymous = await send('DELETE', `/api/auth/teams/${acme.id}/invitations/${sent.id}`, {
      cookie: '',
    })
    expect(anonymous.response?.status).toBe(401)
    expect(
      await (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.json(),
    ).toHaveLength(1)
  })
})

describe('B-06: the mailed invitation link opens a page served by the auth API', () => {
  test('the link points at {api}/auth/team-invitations; GET only shows a page, the button joins', async () => {
    const { send, register, createTeam, invite } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme Secret Project')
    const sent = await invite(ada, acme.id, 'zed@mail.test')
    expect(sent.url).toBe(`${BASE}/api/auth/team-invitations/${sent.token}`)
    const path = new URL(sent.url).pathname

    // A mail scanner (no session): a page that says to sign in, and reveals nothing.
    const scanner = await send('GET', path, { accept: 'text/html', cookie: '' })
    expect(scanner.response?.status).toBe(200)
    expect(scanner.response?.headers.get('content-type')).toMatch(/^text\/html/)
    expect(scanner.response?.headers.get('cache-control')).toBe('no-store')
    const scannerPage = (await scanner.response?.text()) ?? ''
    expect(scannerPage).toContain('Sign in')
    expect(scannerPage).not.toContain('Acme')
    expect(scannerPage).not.toContain('<form')

    // The invitee, signed in: one button that posts the same URL with the CSRF token.
    const zed = await register('zed@mail.test')
    const shown = await send('GET', path, { accept: 'text/html' }, zed)
    const page = (await shown.response?.text()) ?? ''
    expect(page).toContain(`<form method="post" action="${path}">`)
    expect(page).not.toContain('Acme')
    // Opening the page twice joined nothing: the invitation is still pending.
    expect(
      await (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.json(),
    ).toHaveLength(1)

    const joined = await send('POST', path, { accept: 'text/html', form: '_token=x' }, zed)
    expect(joined.response?.status).toBe(200)
    expect(await joined.response?.text()).toContain('You joined Acme Secret Project')
    expect(
      await (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.json(),
    ).toEqual([])
    // Single use: the same button again is refused, as a page.
    const twice = await send('POST', path, { accept: 'text/html', form: '' }, zed)
    expect(twice.response?.status).toBe(422)
    expect(twice.response?.headers.get('content-type')).toMatch(/^text\/html/)
  })

  test('attack: a forwarded link is useless to another account and stays pending; JSON callers get JSON', async () => {
    const { send, register, createTeam, invite } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const sent = await invite(ada, acme.id, 'zed@mail.test')
    const path = new URL(sent.url).pathname
    const mallory = await register('mallory@evil.test')
    const stolen = await send('POST', path, { body: {} }, mallory)
    expect(stolen.response?.status).toBeGreaterThanOrEqual(400)
    expect(stolen.response?.headers.get('content-type')).toBe('application/problem+json')
    // The problem names the route, never the secret in its path.
    const stolenBody = (await problemOf(stolen)) as { instance?: string }
    expect(stolenBody.instance).toBe('/api/auth/team-invitations/{token}')
    expect(JSON.stringify(stolenBody)).not.toContain(sent.token)
    expect(
      await (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.json(),
    ).toHaveLength(1)
    // A cross-site form post (another origin) is refused before the invitation is touched.
    const zed = await register('zed@mail.test')
    const crossSite = await send(
      'POST',
      path,
      { accept: 'text/html', form: '', origin: 'https://evil.test', site: 'cross-site' },
      zed,
    )
    expect(crossSite.response?.status).toBe(403)
    expect(
      await (await send('GET', `/api/auth/teams/${acme.id}/invitations`, {}, ada)).response?.json(),
    ).toHaveLength(1)
    // JSON callers (scripts) accept with a JSON answer: the team.
    const viaApi = await send('POST', path, { body: {} }, zed)
    expect(viaApi.response?.status).toBe(200)
    expect(await jsonOf(viaApi)).toMatchObject({ id: acme.id, name: 'Acme' })
  })
})

describe('B-07: one problem shape for every auth answer', () => {
  test('engine and provider errors carry a type URI, a catalog title, instance and traceId', async () => {
    const { send, register } = await boot()
    const bob = await register('bob@globex.test')
    const switched = await send(
      'POST',
      '/api/auth/teams/0190f2a0-0000-7000-8000-00000000000a/switch',
      { body: {}, requestId: 'req-b07-1' },
      bob,
    )
    expect(switched.response?.status).toBe(404)
    const problem = await problemOf(switched)
    expect(problem).toMatchObject({
      status: 404,
      code: 'not_found',
      instance: '/api/auth/teams/0190f2a0-0000-7000-8000-00000000000a/switch',
      traceId: 'req-b07-1',
    })
    expect(problem['type']).not.toBe('about:blank')
    expect(String(problem['title'])).not.toMatch(/\.$/)

    // A provider route (sign-in) and the app-route gate use the same shape.
    const signIn = await send('POST', '/api/auth/sign-in', {
      body: { email: 'bob@globex.test', password: 'wrong-password-123' },
      requestId: 'req-b07-2',
      cookie: '',
    })
    expect(await problemOf(signIn)).toMatchObject({
      traceId: 'req-b07-2',
      instance: '/api/auth/sign-in',
    })
    const gate = await send('GET', '/api/projects', {
      authorization: 'Bearer svp_not-a-token',
      tenant: '0190f2a0-0000-7000-8000-00000000000a',
      requestId: 'req-b07-3',
    })
    // No actor: the app's own gate decides later; the hook itself never invents a tenant.
    expect(gate.tenant).toBeUndefined()

    // Field problems keep their issues, in the framework's `issues` + `fieldErrors` form.
    const invalid = await send('POST', '/api/auth/teams', { body: { name: '' } }, bob)
    expect(invalid.response?.status).toBe(422)
    const body = await problemOf(invalid)
    expect(body['code']).toBe('validation_failed')
    expect(body['issues']).toEqual([expect.objectContaining({ field: 'name' })])
    expect(body['fieldErrors']).toHaveProperty('name')
  })

  test('the last-owner guard has a title without the word admin', async () => {
    const { send, register, createTeam } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const me = (await (await send('GET', '/api/auth/user', {}, ada)).response?.json()) as {
      user: { id: string }
    }
    const leave = await send('DELETE', `/api/auth/teams/${acme.id}/members/${me.user.id}`, {}, ada)
    expect(leave.response?.status).toBe(409)
    const problem = await problemOf(leave)
    expect(problem['title']).toBe('A team needs at least one owner')
  })
})

describe('B-09: POST /teams takes a slug', () => {
  test('the slug given is kept; a taken one is a 422 on slug', async () => {
    const { send, register, createTeam } = await boot()
    const ada = await register('ada@acme.test')
    expect((await createTeam(ada, 'Acme', 'acme-hq')).slug).toBe('acme-hq')
    const taken = await send(
      'POST',
      '/api/auth/teams',
      { body: { name: 'Again', slug: 'acme-hq' } },
      ada,
    )
    expect(taken.response?.status).toBe(422)
    expect((await problemOf(taken))['issues']).toEqual([expect.objectContaining({ field: 'slug' })])
  })
})

describe("B-19: a personal access token reaches its user's team data with X-Tenant-Id", () => {
  test('in its own team the token acts with the membership role only; no header, no team', async () => {
    const { send, register, createTeam, mint } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const token = await mint(ada)
    const bearer = `Bearer ${token}`

    const outside = await send('GET', '/api/projects', { authorization: bearer, cookie: '' })
    expect(outside.response).toBeUndefined()
    expect(outside.actor?.tenantId).toBeUndefined()
    expect(outside.tenant).toBeUndefined()

    const inside = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: acme.id,
      cookie: '',
    })
    expect(inside.response).toBeUndefined()
    expect(inside.actor).toMatchObject({
      id: expect.any(String),
      type: 'user',
      tenantId: acme.id,
      roles: ['owner'],
    })
    expect(inside.tenant?.id).toBe(acme.id)
    // Upper-case ids name the same team.
    const upper = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: acme.id.toUpperCase(),
      cookie: '',
    })
    expect(upper.actor?.tenantId).toBe(acme.id)
  })

  test('attack: a token never reaches a team its user is not in (now), whatever the header says', async () => {
    const { send, register, createTeam, invite, mint } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const bob = await register('bob@globex.test')
    const globex = await createTeam(bob, 'Globex')
    const zed = await register('zed@mail.test')
    const sent = await invite(ada, acme.id, 'zed@mail.test')
    await send('POST', '/api/auth/team-invitations/accept', { body: { token: sent.token } }, zed)
    const token = await mint(zed)
    const bearer = `Bearer ${token}`

    // Another team: refused, not ignored.
    const foreign = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: globex.id,
      cookie: '',
    })
    expect(foreign.response?.status).toBe(403)
    expect(foreign.response?.headers.get('content-type')).toBe('application/problem+json')
    // A team that does not exist: refused the same way (no enumeration of team ids).
    const missing = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: '0190f2a0-0000-7000-8000-00000000000a',
      cookie: '',
    })
    expect(missing.response?.status).toBe(403)
    expect(await missing.response?.text()).toBe(
      await (
        await send('GET', '/api/projects', { authorization: bearer, tenant: globex.id, cookie: '' })
      ).response?.text(),
    )
    // Malformed headers resolve no team at all.
    for (const tenant of ['not-a-uuid', `${acme.id},${globex.id}`, `${globex.id} `.repeat(3)]) {
      const odd = await send('GET', '/api/projects', { authorization: bearer, tenant, cookie: '' })
      expect(odd.actor?.tenantId, tenant).toBeUndefined()
    }
    // In Acme, zed is a member: never a platform role, never `owner`.
    const inAcme = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: acme.id,
      cookie: '',
    })
    expect(inAcme.actor?.roles).toEqual(['member'])

    // Removed from Acme: the very next request with the same token loses the team.
    const zedId = inAcme.actor?.id ?? ''
    const removed = await send('DELETE', `/api/auth/teams/${acme.id}/members/${zedId}`, {}, ada)
    expect(removed.response?.status).toBe(204)
    const after = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: acme.id,
      cookie: '',
    })
    expect(after.response?.status).toBe(403)

    // A revoked token is nobody, header or not.
    const list = await send('GET', '/api/auth/user/api-tokens', {}, zed)
    const [first] = (await jsonOf(list)) as { id: string }[]
    await send('DELETE', `/api/auth/user/api-tokens/${first?.id}`, {}, zed)
    const dead = await send('GET', '/api/projects', {
      authorization: bearer,
      tenant: acme.id,
      cookie: '',
    })
    expect(dead.actor).toBeNull()
    expect(dead.tenant).toBeUndefined()
  })

  test('a session still cannot pick a team by header; a token cannot manage members', async () => {
    const { send, register, createTeam, mint } = await boot()
    const ada = await register('ada@acme.test')
    const acme = await createTeam(ada, 'Acme')
    const bob = await register('bob@globex.test')
    const globex = await createTeam(bob, 'Globex')
    // Bob's session is in Globex; a header naming Acme changes nothing.
    const spoof = await send('GET', '/api/projects', { tenant: acme.id }, bob)
    expect(spoof.tenant?.id).toBe(globex.id)
    // The owner's token cannot invite or remove members through the v1 members routes.
    const token = await mint(ada)
    const members = await send('POST', `/api/auth/tenants/${acme.id}/members`, {
      authorization: `Bearer ${token}`,
      tenant: acme.id,
      body: { email: 'x@mail.test', role: 'member' },
      cookie: '',
    })
    expect(members.response?.status).toBe(403)
  })
})
