/**
 * Every route a signed-in team owner can reach answers the same whether or not an email address
 * has an account, and nobody joins a team without accepting an invitation.
 *
 * For every route, two fresh identical worlds ("twins") are built: same config, same owner and
 * team. The only difference is that in world A the probe address has an account. The owner calls
 * the route in both worlds with the probe address (and the probe's id where a route takes a user
 * id); the answers (status, body, cookie names) must match once random ids, secrets and
 * timestamps are masked. A route added later is covered automatically: the list comes from
 * `listAuthRoutes`.
 *
 * Runs with email verification on, the configuration in which the engine promises this (without
 * it, `POST /register` has to report a taken address; that is documented and tested elsewhere).
 */
import { describe, expect, it } from 'vitest'
import { createAuthHandler, listAuthRoutes } from '../../src/engine/http/routes.ts'
import type { PasswordHasher } from '../../src/engine/password/hasher.ts'
import { Browser, harness, PASSWORD } from './helpers/harness.ts'

const APP = 'http://localhost:3000'
const PROBE = 'probe.person@acme.test'
const PROBE_NAME = 'Probe Q. Person'

const config = {
  features: {
    registration: true,
    emailVerification: true,
    twoFactor: true,
    passkeys: true,
    emailLink: true,
    apiTokens: true,
    teams: true,
    impersonation: true,
  },
  teams: { personal: false },
  passkeys: { rpId: 'localhost', rpName: 'Acme', origins: [APP] },
}

/**
 * A hasher with no cost: what is compared here is the answers, not timing (that has its own
 * test), and a real hash per sign-in would make this sweep slow on a busy machine.
 */
const PLAIN_HASHER: PasswordHasher = {
  hash: async (password) => `plain$${password}`,
  verify: async (password, stored) => stored === `plain$${password}`,
  needsRehash: () => false,
  verifyDummy: async () => false,
}

/** One world: an auth instance with a signed-in-able owner and their team. */
async function world(probeExists: boolean) {
  const h = harness({ config, hasher: PLAIN_HASHER })
  const owner = await h.user('owner@acme.test')
  // The probe's own password is not the one the requests send: a correct password would sign the
  // probe in, which is not what is compared here.
  const probe = probeExists
    ? await h.user(PROBE, { password: 'the-probe-own-password' })
    : undefined
  if (probe) await h.store.updateUser(probe.id, { name: PROBE_NAME })
  const signIn = await h.signedIn(owner.email)
  const team = await h.auth.teams.create(signIn.req, { name: 'Acme', slug: 'acme' })
  return { h, handle: createAuthHandler(h.auth), team, probeId: probe?.id }
}

/** Cookies kept across requests in one fake browser (name → value). */
class Jar {
  readonly cookies = new Map<string, string>()
  header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ')
  }
  take(response: Response): string[] {
    const names: string[] = []
    for (const line of response.headers.getSetCookie()) {
      const [pair = ''] = line.split(';')
      const at = pair.indexOf('=')
      const name = pair.slice(0, at)
      const value = pair.slice(at + 1)
      names.push(`${name}${value === '' ? ' (cleared)' : ''}`)
      if (value === '') this.cookies.delete(name)
      else this.cookies.set(name, value)
    }
    return names.sort()
  }
}

/** Hide what is random or time-based, so two worlds can be compared. */
function mask(text: string): string {
  return text
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<id>')
    .replace(/[A-Za-z0-9_-]{20,}/g, '<random>')
    .replace(/\b[0-9a-f]{16}\b/g, '<handle>')
    .replace(/\b\d{13}\b/g, '<time>')
}

const BODY = {
  email: PROBE,
  name: 'Someone',
  password: PASSWORD,
  current: PASSWORD,
  role: 'member',
  token: 'not-a-token',
  code: '000000',
  mode: 'passwordless',
}

describe('owner-reachable routes answer alike for an address with and without an account', () => {
  it('every engine route, in two worlds that differ only by the probe account', async () => {
    const sample = await world(true)
    const routes = listAuthRoutes(sample.h.auth).filter(
      (r) => r.feature === undefined || sample.h.auth.config.features[r.feature],
    )
    // The email-taking routes an owner can aim at other people must be in the sweep.
    expect(routes.map((r) => `${r.method} ${r.path}`)).toEqual(
      expect.arrayContaining([
        'POST /teams/:team/invitations',
        'POST /register',
        'POST /forgot-password',
        'POST /email-link',
      ]),
    )
    for (const route of routes) {
      const [a, b] = await Promise.all([world(true), world(false)])
      const answers: string[] = []
      for (const w of [a, b]) {
        const jar = new Jar()
        const login = await w.handle(
          new Request(`${APP}/login`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
            body: JSON.stringify({ email: 'owner@acme.test', password: PASSWORD }),
          }),
          { ip: '198.51.100.7' },
        )
        expect(login.status, 'owner sign-in').toBe(200)
        jar.take(login)
        const path = route.path
          .replace(':team', w.team.id)
          .replace(/:(?:user|id)\b/, a.probeId ?? 'x')
          .replace(/:[a-z]+/g, 'x')
        const hasBody = route.method !== 'GET'
        const response = await w.handle(
          new Request(`${APP}${path}`, {
            method: route.method,
            headers: {
              cookie: jar.header(),
              'sec-fetch-site': 'same-origin',
              ...(hasBody ? { 'content-type': 'application/json' } : {}),
            },
            ...(hasBody ? { body: JSON.stringify(BODY) } : {}),
          }),
          { ip: '198.51.100.7' },
        )
        const text = await response.text()
        expect(text, `${route.method} ${route.path} shows no name`).not.toContain(PROBE_NAME)
        answers.push(
          mask(JSON.stringify({ status: response.status, cookies: jar.take(response), text })),
        )
        await w.h.auth.idle()
      }
      expect(answers[0], `${route.method} ${route.path}`).toBe(answers[1])
      // Nobody joined the owner's team, whatever the route did.
      expect(a.probeId && (await a.h.store.findMember(a.team.id, a.probeId))).toBeUndefined()
    }
  }, 240_000)
})

describe('joining a team takes the invitee’s acceptance', () => {
  it('an invitation adds nobody; only the invited address, signed in, can accept it', async () => {
    const { h, team } = await world(true)
    const owner = await h.signedIn('owner@acme.test')
    await h.auth.teams.invite(owner.req, { teamId: team.id, email: PROBE, role: 'member' })
    expect((await h.store.listMembers(team.id)).map((m) => m.role)).toEqual(['owner'])
    const token = await h.mailedToken('team-invitation', PROBE)
    // Someone else signed in cannot use it.
    await h.user('other@acme.test')
    const other = await h.signedIn('other@acme.test')
    await expect(h.auth.teams.accept(other.req, { token })).rejects.toMatchObject({
      code: 'invalid_token',
    })
    const probe = new Browser()
    await h.auth.passwords.login(probe.req, { email: PROBE, password: 'the-probe-own-password' })
    await h.auth.teams.accept(probe.req, { token })
    expect((await h.store.listMembers(team.id)).map((m) => m.role).sort()).toEqual([
      'member',
      'owner',
    ])
  })

  it('invitations are budgeted per inviting account, across teams', async () => {
    const { h, team } = await world(true)
    const owner = await h.signedIn('owner@acme.test')
    const second = await h.auth.teams.create(owner.req, { name: 'Second' })
    const max = h.auth.config.limits.invitePerAccount.max
    for (let i = 0; i < max; i++)
      await h.auth.teams.invite(owner.req, {
        teamId: i % 2 === 0 ? team.id : second.id,
        email: `n${i}@acme.test`,
        role: 'member',
      })
    await expect(
      h.auth.teams.invite(owner.req, {
        teamId: second.id,
        email: 'more@acme.test',
        role: 'member',
      }),
    ).rejects.toMatchObject({ code: 'rate_limited' })
  })
})
