// B-19, as decided for 0.5.3: a personal access token reaches team data only when it was created
// BOUND to one team (`auth:token:create --team`, `auth.system.createToken({ teamId })`), and then
// only that team, only while its user is a member, with the membership role only. Every token
// made before 0.5.3 is unbound and keeps exactly the access it had: no team at all. Driven through
// the native engine and `authenticateRequest` with the provider's resolver order (session, token
// team, header for services only); `test/teams-api.test.ts` checks the provider's own wiring.
import type { Actor } from '@strutvane/framework/contracts'
import { describe, expect, test } from 'vitest'
import { AuthError } from '../src/engine/errors.ts'
import type { AuthStore } from '../src/engine/ports/store.ts'
import { memoryAuthStore } from '../src/engine/store/memory.ts'
import { sqliteAuthStore } from '../src/engine/store/sqlite.ts'
import { createNativeEngine } from '../src/identity/native.ts'
import { authenticateRequest } from '../src/middleware/core.ts'
import { headerResolver, sessionResolver, tokenTeamResolver } from '../src/tenancy/resolver.ts'
import {
  TOKEN_ABILITIES_ATTR,
  TOKEN_TEAM_ATTR,
  tokenTeamOf,
  withoutTokenAttributes,
} from '../src/token-abilities.ts'
import { sqliteWithAuthSchema } from './support/auth-schema.ts'

const BASE = 'http://localhost:3000'
const APP_KEY = `base64:${Buffer.alloc(32, 7).toString('base64')}` // trufflehog:ignore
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
  // The store is the test's too, to change memberships behind the engine's back (as a direct
  // database edit or an app's own code would).
  const store = memoryAuthStore()
  const native = createNativeEngine({
    baseURL: BASE,
    store,
    appKey: APP_KEY,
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
  return { native, store, system, ada, bob, acme, globex, call }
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
    // The membership ended, so its bound token is gone: it authenticates nobody, in any team.
    for (const header of [undefined, acme?.id]) {
      const after = await call(plainText, header)
      expect(after.actor, String(header)).toBeNull()
      expect(after.tenant, String(header)).toBeUndefined()
    }
    expect(await system.listTokens(bob.id)).toEqual([])
  })

  test('attack: removed and added back (even as owner), an old bound token never returns', async () => {
    const { system, bob, acme, call } = await setup()
    const teamId = acme?.id ?? ''
    await system.setMember({ teamId, userId: bob.id, role: 'member' })
    const { plainText } = await system.createToken({ userId: bob.id, name: 'acme', teamId })
    // Through the engine: removing deletes the token; re-adding cannot revive it.
    await system.removeMember({ teamId, userId: bob.id })
    await system.setMember({ teamId, userId: bob.id, role: 'owner' })
    expect((await call(plainText)).actor).toBeNull()
    // A token bound through the new membership acts with the new role; a role change keeps it.
    const fresh = await system.createToken({ userId: bob.id, name: 'acme 2', teamId })
    expect((await call(fresh.plainText)).actor?.roles).toEqual(['owner'])
    await system.setMember({ teamId, userId: bob.id, role: 'member' })
    expect((await call(fresh.plainText)).actor?.roles).toEqual(['member'])
    expect((await system.listTokens(bob.id)).map((t) => t.name)).toEqual(['acme 2'])
  })

  test('attack: a membership removed behind the engine and added back leaves old bound tokens refused', async () => {
    const { store, system, bob, acme, call } = await setup()
    const teamId = acme?.id ?? ''
    await system.setMember({ teamId, userId: bob.id, role: 'member' })
    const { plainText } = await system.createToken({ userId: bob.id, name: 'acme', teamId })
    expect((await call(plainText)).status).toBe(200)
    // Not through the engine (a direct database edit, an app's own code): the token survives...
    await store.removeMember(teamId, bob.id)
    await store.putMember({ teamId, userId: bob.id, role: 'owner' })
    // ...but it was bound through the old membership row: refused (403), no role.
    const back = await call(plainText)
    expect(back.status).toBe(403)
    expect((await call(plainText, teamId)).status).toBe(403)
    // A token bound through the new membership works.
    const fresh = await system.createToken({ userId: bob.id, name: 'new', teamId })
    expect((await call(fresh.plainText)).actor).toMatchObject({
      tenantId: teamId,
      roles: ['owner'],
    })
  })

  test('a team-bound token in an app whose teams are now off holds no role (never platform roles)', async () => {
    const { store, system, ada, acme } = await setup()
    const { plainText } = await system.createToken({
      userId: ada.id,
      name: 'acme',
      teamId: acme?.id,
    })
    const off = createNativeEngine({
      baseURL: BASE,
      store,
      appKey: APP_KEY,
      config: { features: { apiTokens: true }, tokens: { abilities: ['*'] } },
    })
    const bound = await off.authenticate(
      new Request(`${BASE}/api/projects`, { headers: { authorization: `Bearer ${plainText}` } }),
    )
    expect(bound.actor?.roles).toEqual([])
    expect(bound.actor?.tenantId).toBeUndefined()
    // An unbound token of the same admin keeps the platform roles it always had.
    const free = await off.auth.system.createToken({ userId: ada.id, name: 'free' })
    const plain = await off.authenticate(
      new Request(`${BASE}/api/projects`, {
        headers: { authorization: `Bearer ${free.plainText}` },
      }),
    )
    expect(plain.actor?.roles).toEqual(['admin'])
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

describe('removing a member whose membership is already gone finishes the token cleanup', () => {
  test('the token delete fails once; the retry removes the tokens (system and team routes)', async () => {
    const base = memoryAuthStore()
    let failures = 0
    const store: AuthStore = {
      ...base,
      deleteTeamTokens: async (userId, teamId) => {
        if (failures > 0) {
          failures--
          throw new Error('database unavailable')
        }
        return await base.deleteTeamTokens(userId, teamId)
      },
    }
    const native = createNativeEngine({
      baseURL: BASE,
      store,
      appKey: APP_KEY,
      config: { features: { teams: true, apiTokens: true }, tokens: { abilities: ['*'] } },
    })
    const { system } = native.auth
    const ada = await system.createUser({ name: 'Ada', email: 'ada@acme.test', password: PASSWORD })
    const bob = await system.createUser({
      name: 'Bob',
      email: 'bob@globex.test',
      password: PASSWORD,
    })
    const acme = await system.createTeam({ name: 'Acme', slug: 'acme', ownerId: ada.id })
    await system.setMember({ teamId: acme.id, userId: bob.id, role: 'member' })
    await system.createToken({ userId: bob.id, name: 'acme', teamId: acme.id })
    // The membership row goes without its tokens (a direct database edit, or an older version
    // that deleted them in a separate step that then failed).
    await base.removeMember(acme.id, bob.id)
    expect((await system.listTokens(bob.id)).map((t) => t.name)).toEqual(['acme'])
    failures = 1
    await expect(system.removeMember({ teamId: acme.id, userId: bob.id })).rejects.toThrow(
      'database unavailable',
    )
    expect((await system.listTokens(bob.id)).map((t) => t.name)).toEqual(['acme'])
    // The retry is idempotent: still "ok", and now the tokens are gone.
    expect(await system.removeMember({ teamId: acme.id, userId: bob.id })).toBe('ok')
    expect(await system.listTokens(bob.id)).toEqual([])
  })
})

describe("attack: an app's actorAttributes cannot fake a token's team or ceiling", () => {
  /** An engine whose `actorAttributes` returns both engine-only keys, pointing at `team`. */
  async function forging(team: () => string | undefined) {
    const store = memoryAuthStore()
    const native = createNativeEngine({
      baseURL: BASE,
      store,
      appKey: APP_KEY,
      config: { features: { teams: true, apiTokens: true }, tokens: { abilities: ['*'] } },
      actorAttributes: () => ({
        plan: 'pro',
        [TOKEN_TEAM_ATTR]: team(),
        [TOKEN_ABILITIES_ATTR]: ['*'],
      }),
    })
    const { system } = native.auth
    const ada = await system.createUser({ name: 'Ada', email: 'ada@acme.test', password: PASSWORD })
    const bob = await system.createUser({
      name: 'Bob',
      email: 'bob@globex.test',
      password: PASSWORD,
    })
    const acme = await system.createTeam({ name: 'Acme', slug: 'acme', ownerId: ada.id })
    const globex = await system.createTeam({ name: 'Globex', slug: 'globex', ownerId: bob.id })
    return { native, system, ada, acme, globex }
  }

  test("a token actor keeps the engine's tokenTeam (null without a header), never the app's", async () => {
    let target: string | undefined
    const { native, system, ada, acme, globex } = await forging(() => target)
    target = globex.id
    const { plainText } = await system.createToken({ userId: ada.id, name: 't', teamId: acme.id })
    const plain = await native.authenticate(
      new Request(`${BASE}/api/projects`, { headers: { authorization: `Bearer ${plainText}` } }),
    )
    // Bound to Acme, no header: the engine names Acme (the bound team), the app's Globex is gone.
    expect(plain.actor?.attrs[TOKEN_TEAM_ATTR]).toBe(acme.id)
    expect(plain.actor?.attrs['plan']).toBe('pro')
    expect(plain.actor?.tenantId).toBe(acme.id)
    // Through the provider's resolvers, Globex is never reached.
    const outcome = await authenticateRequest(
      new Request(`${BASE}/api/projects`, { headers: { authorization: `Bearer ${plainText}` } }),
      { engine: native, tenancy: { resolvers: RESOLVERS } },
    )
    expect(outcome.ok ? outcome.state.tenant?.id : 'refused').toBe(acme.id)
    // An unbound token with no header: tokenTeam is set by the engine, to null.
    const free = await system.createToken({ userId: ada.id, name: 'free' })
    const unbound = await native.authenticate(
      new Request(`${BASE}/api/projects`, {
        headers: { authorization: `Bearer ${free.plainText}` },
      }),
    )
    expect(Object.hasOwn(unbound.actor?.attrs ?? {}, TOKEN_TEAM_ATTR)).toBe(true)
    expect(unbound.actor?.attrs[TOKEN_TEAM_ATTR]).toBeNull()
    expect(tokenTeamOf(unbound.actor ?? null)).toBeUndefined()
  })

  test('a session actor never carries the token keys, so no resolver treats it as a token', async () => {
    const { native, globex } = await forging(() => globex.id)
    const signIn = await native.signIn(
      { email: 'ada@acme.test', password: PASSWORD },
      new Request(`${BASE}/api/auth/login`, { method: 'POST' }),
    )
    const actor = signIn.ok ? signIn.value.actor : null
    expect(actor).not.toBeNull()
    expect(Object.hasOwn(actor?.attrs ?? {}, TOKEN_TEAM_ATTR)).toBe(false)
    expect(Object.hasOwn(actor?.attrs ?? {}, TOKEN_ABILITIES_ATTR)).toBe(false)
    expect(actor?.attrs['plan']).toBe('pro')
    expect(tokenTeamOf(actor)).toBeUndefined()
  })

  test('withoutTokenAttributes drops only the engine keys and keeps a __proto__ key as plain data', () => {
    const attrs = JSON.parse(
      '{"__proto__": {"polluted": true}, "plan": "pro", "tokenTeam": "x", "tokenAbilities": ["*"]}',
    ) as Record<string, unknown>
    const out = withoutTokenAttributes(attrs)
    expect(Object.keys(out).sort()).toEqual(['__proto__', 'plan'])
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype)
    expect((out as { polluted?: unknown }).polluted).toBeUndefined()
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined()
  })

  test('tokenTeamOf answers only for an actor that carries both engine keys', () => {
    const team = '0190f2a0-0000-7000-8000-00000000000a'
    const actor = (attrs: Record<string, unknown>): Actor => ({
      type: 'user',
      id: '1',
      roles: [],
      attrs,
    })
    expect(tokenTeamOf(actor({ [TOKEN_TEAM_ATTR]: team }))).toBeUndefined()
    expect(tokenTeamOf(actor({ [TOKEN_TEAM_ATTR]: team, [TOKEN_ABILITIES_ATTR]: [] }))).toBe(team)
    expect(
      tokenTeamOf(actor({ [TOKEN_TEAM_ATTR]: null, [TOKEN_ABILITIES_ATTR]: [] })),
    ).toBeUndefined()
    expect(
      tokenTeamOf(actor({ [TOKEN_TEAM_ATTR]: '', [TOKEN_ABILITIES_ATTR]: [] })),
    ).toBeUndefined()
    expect(tokenTeamOf(null)).toBeUndefined()
  })
})

describe('a schema without the 0.5.3 token columns (auth:migration not run yet)', () => {
  test('removing a member deletes nothing and does not fail; unbound tokens still work', async () => {
    const db = sqliteWithAuthSchema()
    try {
      for (const { name } of db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'personal_access_tokens' AND sql LIKE '%team_id%'",
        )
        .all() as { name: string }[])
        db.exec(`DROP INDEX "${name}"`)
      db.exec('ALTER TABLE personal_access_tokens DROP COLUMN team_member_seq')
      db.exec('ALTER TABLE personal_access_tokens DROP COLUMN team_id')
      const store = sqliteAuthStore(db)
      expect(await store.deleteTeamTokens('1', '0190f2a0-0000-7000-8000-00000000000a')).toBe(0)
      await store.addToken({
        id: 't',
        userId: '1',
        name: 'old',
        digest: 'd',
        abilities: ['*'],
        createdAt: 1,
        lastUsedAt: null,
        expiresAt: null,
      })
      expect((await store.findTokenByDigest('d'))?.teamId).toBeNull()
    } finally {
      db.close()
    }
  })
})
