// B-19, as decided for 0.5.3: a personal access token reaches team data only when it was created
// BOUND to one team (`auth:token:create --team`, `auth.system.createToken({ teamId })`), and then
// only that team, only while its user is a member, with the membership role only. Every token
// made before 0.5.3 is unbound and keeps exactly the access it had: no team at all. Driven through
// the native engine and `authenticateRequest` with the provider's resolver order (session, token
// team, header for services only); `test/teams-api.test.ts` checks the provider's own wiring.
import type { Actor } from '@strutvane/framework/contracts'
import { describe, expect, test } from 'vitest'
import { AuthError } from '../src/engine/errors.ts'
import { createNativeEngine } from '../src/identity/native.ts'
import { authenticateRequest } from '../src/middleware/core.ts'
import { headerResolver, sessionResolver, tokenTeamResolver } from '../src/tenancy/resolver.ts'
import { TOKEN_TEAM_ATTR } from '../src/token-abilities.ts'

const BASE = 'http://localhost:3000'
const PASSWORD = 'a long enough password for the token tests' // trufflehog:ignore

/** The provider's resolver order (src/provider.ts). */
const RESOLVERS = [
  sessionResolver(),
  tokenTeamResolver(),
  headerResolver({
    trust: ({ actor }) => actor?.type === 'service' && actor.tenantId === undefined,
  }),
]

async function setup(features: Record<string, boolean> = { teams: true, apiTokens: true }) {
  const native = createNativeEngine({
    baseURL: BASE,
    config: { features, tokens: { abilities: ['*'] } },
  })
  const { system } = native.auth
  const ada = await system.createUser({
    name: 'Ada',
    email: 'ada@acme.test',
    password: PASSWORD,
    roles: ['admin'],
  })
  const bob = await system.createUser({ name: 'Bob', email: 'bob@globex.test', password: PASSWORD })
  const acme = features['teams']
    ? await system.createTeam({ name: 'Acme', slug: 'acme', ownerId: ada.id })
    : undefined
  const globex = features['teams']
    ? await system.createTeam({ name: 'Globex', slug: 'globex', ownerId: bob.id })
    : undefined
  /** One request through authentication and tenant resolution, as the provider runs it. */
  const call = async (token: string, tenant?: string) => {
    const headers = new Headers({ authorization: `Bearer ${token}` })
    if (tenant !== undefined) headers.set('x-tenant-id', tenant)
    const outcome = await authenticateRequest(new Request(`${BASE}/api/projects`, { headers }), {
      engine: native,
      tenancy: { resolvers: RESOLVERS },
    })
    return outcome.ok
      ? {
          status: 200,
          actor: outcome.state.actor as Actor | null,
          tenant: outcome.state.tenant?.id,
        }
      : { status: outcome.response.status, actor: null, tenant: undefined }
  }
  return { native, system, ada, bob, acme, globex, call }
}

const errorOf = async (run: () => Promise<unknown>): Promise<AuthError> => {
  try {
    await run()
  } catch (error) {
    if (error instanceof AuthError) return error
    throw error
  }
  throw new Error('expected an AuthError')
}

describe('an unbound token (every token made before 0.5.3) reaches no team', () => {
  test('without a header: its user, outside any team, platform roles; with any team header: 403', async () => {
    const { system, ada, acme, globex, call } = await setup()
    const { plainText, token } = await system.createToken({ userId: ada.id, name: 'old *' })
    expect(token.teamId).toBeNull()
    expect(token.abilities).toEqual(['*'])

    const outside = await call(plainText)
    expect(outside).toMatchObject({ status: 200, tenant: undefined })
    expect(outside.actor?.tenantId).toBeUndefined()
    expect(outside.actor?.roles).toEqual(['admin'])

    // Ada OWNS Acme: an unbound token still gets nothing there, nor anywhere else.
    for (const team of [acme?.id ?? '', globex?.id ?? '', '0190f2a0-0000-7000-8000-00000000000a'])
      expect((await call(plainText, team)).status, team).toBe(403)
    // Upper case and padding name the same team: still refused.
    expect((await call(plainText, ` ${(acme?.id ?? '').toUpperCase()} `)).status).toBe(403)
    // A malformed header asks for no team: the token acts outside any team, as before.
    expect((await call(plainText, 'not-a-uuid')).tenant).toBeUndefined()
  })
})

describe('a token bound to one team', () => {
  test('acts in that team with the membership role, with or without the header', async () => {
    const { system, bob, acme, call } = await setup()
    await system.setMember({ teamId: acme?.id ?? '', userId: bob.id, role: 'member' })
    const { plainText, token } = await system.createToken({
      userId: bob.id,
      name: 'acme sync',
      teamId: acme?.id,
    })
    expect(token.teamId).toBe(acme?.id)
    for (const header of [undefined, acme?.id, acme?.id.toUpperCase(), 'garbage']) {
      const inside = await call(plainText, header)
      expect(inside.status, String(header)).toBe(200)
      expect(inside.tenant, String(header)).toBe(acme?.id)
      expect(inside.actor, String(header)).toMatchObject({ tenantId: acme?.id, roles: ['member'] })
    }
  })

  test('attack: another team is refused, even one its user owns', async () => {
    const { system, bob, acme, globex, call } = await setup()
    await system.setMember({ teamId: acme?.id ?? '', userId: bob.id, role: 'member' })
    const { plainText } = await system.createToken({
      userId: bob.id,
      name: 'acme only',
      teamId: acme?.id,
    })
    // Bob owns Globex, but this token is bound to Acme.
    const other = await call(plainText, globex?.id)
    expect(other.status).toBe(403)
    expect((await call(plainText, '0190f2a0-0000-7000-8000-00000000000a')).status).toBe(403)
  })

  test('attack: removed from the team, the token is refused at once (403, never outside the team)', async () => {
    const { system, bob, acme, call } = await setup()
    await system.setMember({ teamId: acme?.id ?? '', userId: bob.id, role: 'member' })
    const { plainText } = await system.createToken({
      userId: bob.id,
      name: 'acme',
      teamId: acme?.id,
    })
    expect((await call(plainText)).status).toBe(200)
    await system.removeMember({ teamId: acme?.id ?? '', userId: bob.id })
    expect((await call(plainText)).status).toBe(403)
    expect((await call(plainText, acme?.id)).status).toBe(403)
  })

  test('creation is refused for a team the user is not in, an unknown team, or with teams off', async () => {
    const { system, bob, acme } = await setup()
    for (const teamId of [acme?.id, '0190f2a0-0000-7000-8000-00000000000a', 'acme', '', 42]) {
      const error = await errorOf(() => system.createToken({ userId: bob.id, name: 'x', teamId }))
      expect(error.code, String(teamId)).toBe('validation_failed')
      expect(
        error.issues.map((i) => [i.field, i.code]),
        String(teamId),
      ).toEqual([['team', 'not_member']])
    }
    expect(await system.listTokens(bob.id)).toEqual([])

    const off = await setup({ apiTokens: true })
    const error = await errorOf(() =>
      off.system.createToken({
        userId: off.bob.id,
        name: 'x',
        teamId: '0190f2a0-0000-7000-8000-00000000000a',
      }),
    )
    expect(error.issues.map((i) => i.field)).toEqual(['team'])
  })
})

describe('the engine actor of a token that asks for a team it may not act in', () => {
  test('has no team and no role, and names the team it asked for', async () => {
    const { native, system, ada, globex } = await setup()
    const { plainText } = await system.createToken({ userId: ada.id, name: 'old' })
    const result = await native.authenticate(
      new Request(`${BASE}/api/projects`, {
        headers: { authorization: `Bearer ${plainText}`, 'x-tenant-id': globex?.id ?? '' },
      }),
    )
    expect(result.actor?.tenantId).toBeUndefined()
    expect(result.actor?.roles).toEqual([])
    expect(result.actor?.attrs[TOKEN_TEAM_ATTR]).toBe(globex?.id)
  })
})
