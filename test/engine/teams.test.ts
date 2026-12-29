import { describe, expect, it } from 'vitest'
import { Browser, type Harness, harness, rejectsWith, STORES } from './helpers/harness.ts'

const config = {
  features: { teams: true, emailVerification: true },
  roles: 'admin-manager-member-viewer' as const,
}

async function invite(
  h: Harness,
  admin: Browser,
  teamId: string,
  email: string,
  role = 'member',
): Promise<string> {
  await h.auth.teams.invite(admin.req, { teamId, email, role })
  return h.mailedToken('team-invitation', email.toLowerCase())
}

describe.each(STORES)('teams (%s store)', (store) => {
  it('new users get a personal team as owner; current team is exposed', async () => {
    const h = harness({ store, config })
    await h.user()
    const b = await h.signedIn('ada@acme.test')
    const current = await h.auth.teams.current(b.req)
    expect(current).toMatchObject({ name: "ada's team", role: 'owner' })
    expect((await h.auth.state(b.req))?.team).toEqual(current)
  })

  it('race: two owners demoting (or removing) each other at once never leave a team without an owner', async () => {
    for (const action of ['demote', 'remove'] as const) {
      const h = harness({ store, config })
      const ada = await h.user('ada@acme.test')
      await h.user('vic@acme.test')
      const adaB = await h.signedIn(ada.email)
      const team = await h.auth.teams.create(adaB.req, { name: 'Acme' })
      const vicB = await h.signedIn('vic@acme.test')
      await h.auth.teams.accept(vicB.req, {
        token: await invite(h, adaB, team.id, 'vic@acme.test', 'owner'),
      })
      const vic = await h.store.findUserByEmail('vic@acme.test')
      const run = (who: Browser, target: string) =>
        action === 'demote'
          ? h.auth.teams.changeRole(who.req, { teamId: team.id, userId: target, role: 'member' })
          : h.auth.teams.removeMember(who.req, { teamId: team.id, userId: target })
      const results = await Promise.allSettled([run(adaB, vic?.id ?? ''), run(vicB, ada.id)])
      expect(
        results.filter((r) => r.status === 'fulfilled'),
        action,
      ).toHaveLength(1)
      const owners = (await h.store.listMembers(team.id)).filter((m) => m.role === 'owner')
      expect(owners, action).toHaveLength(1)
    }
  })

  it('attack: invitations cannot be used to mail-bomb arbitrary addresses (per-account limit, across teams)', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const personal = await h.auth.teams.current(ada.req)
    const other = await h.auth.teams.create(ada.req, { name: 'Second' })
    // Any registered user is admin of a personal team, so the budget is per inviting account,
    // not per team: switching teams must not reset it.
    for (let i = 0; i < 20; i++)
      await h.auth.teams.invite(ada.req, {
        teamId: i % 2 === 0 ? personal?.id : other.id,
        email: `victim+${i}@mail.test`,
        role: 'member',
      })
    const err = await rejectsWith(
      () =>
        h.auth.teams.invite(ada.req, {
          teamId: other.id,
          email: 'victim+x@mail.test',
          role: 'member',
        }),
      'rate_limited',
    )
    expect(err.retryAfterSeconds).toBeGreaterThan(0)
    await h.auth.idle()
    expect(h.mails.filter((m) => m.kind === 'team-invitation')).toHaveLength(20)
    expect(
      (await h.store.listInvitations(other.id)).some((i) => i.email === 'victim+x@mail.test'),
    ).toBe(false)
  })

  it('invitation: email-bound, single-use, expires; a forwarded invitation is useless', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    await h.user('vic@acme.test')
    await h.user('eve@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const team = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const token = await invite(h, ada, team.id, 'VIC@acme.test', 'viewer')
    // Eve got the forwarded mail: refused, with the same answer as a bogus token
    const eve = await h.signedIn('eve@acme.test')
    await rejectsWith(() => h.auth.teams.accept(eve.req, { token }), 'invalid_token')
    await rejectsWith(
      () => h.auth.teams.accept(eve.req, { token: 'A'.repeat(43) }),
      'invalid_token',
    )
    const vic = await h.signedIn('vic@acme.test')
    const before = vic.get('strutvane_session')
    expect(await h.auth.teams.accept(vic.req, { token })).toEqual({
      id: team.id,
      name: 'Acme',
      slug: null,
      role: 'viewer',
    })
    expect(vic.get('strutvane_session')).not.toBe(before) // privilege change → rotation
    expect((await h.auth.teams.current(vic.req))?.id).toBe(team.id)
    await rejectsWith(() => h.auth.teams.accept(vic.req, { token }), 'invalid_token')
    const late = await invite(h, ada, team.id, 'eve@acme.test')
    h.clock.advance(7 * 24 * 60 * 60_000)
    const eveAgain = await h.signedIn('eve@acme.test')
    await rejectsWith(() => h.auth.teams.accept(eveAgain.req, { token: late }), 'invalid_token')
  })

  it('an unverified invitee must verify first', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    await h.user('new@acme.test', { verified: false })
    const ada = await h.signedIn('ada@acme.test')
    const team = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const token = await invite(h, ada, team.id, 'new@acme.test')
    await rejectsWith(
      async () => h.auth.teams.accept((await h.signedIn('new@acme.test')).req, { token }),
      'email_not_verified',
    )
  })

  it('only owners manage; non-members get not_found; team roles only (never admin)', async () => {
    const h = harness({ store, config })
    for (const e of ['ada', 'vic', 'out']) await h.user(`${e}@acme.test`)
    const ada = await h.signedIn('ada@acme.test')
    const team = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const vic = await h.signedIn('vic@acme.test')
    await h.auth.teams.accept(vic.req, {
      token: await invite(h, ada, team.id, 'vic@acme.test', 'manager'),
    })
    await rejectsWith(
      () => h.auth.teams.invite(vic.req, { teamId: team.id, email: 'x@acme.test', role: 'member' }),
      'forbidden',
    )
    const outsider = await h.signedIn('out@acme.test')
    await rejectsWith(
      () =>
        h.auth.teams.invite(outsider.req, {
          teamId: team.id,
          email: 'x@acme.test',
          role: 'member',
        }),
      'not_found',
    )
    await rejectsWith(() => h.auth.teams.members(outsider.req, { teamId: team.id }), 'not_found')
    await rejectsWith(() => h.auth.teams.switch(outsider.req, { teamId: team.id }), 'not_found')
    await rejectsWith(
      () => h.auth.teams.invite(ada.req, { teamId: team.id, email: 'x@acme.test', role: 'admin' }),
      'validation_failed',
    )
    await rejectsWith(
      () => h.auth.teams.changeRole(ada.req, { teamId: team.id, userId: 'x', role: 'admin' }),
      'validation_failed',
    )
    // Inviting a current member answers like any other address and changes nothing.
    const again = await h.auth.teams.invite(ada.req, {
      teamId: team.id,
      email: 'vic@acme.test',
      role: 'member',
    })
    expect(again).toMatchObject({ email: 'vic@acme.test', role: 'member' })
    expect((await h.store.listInvitations(team.id)).map((i) => i.id)).not.toContain(again.id)
    expect(
      (await h.auth.teams.members(vic.req, { teamId: team.id })).map((m) => m.role).sort(),
    ).toEqual(['manager', 'owner'])
    // auth#32: the roster carries team, user and role only; the row key and the membership id
    // (what tokens are bound to) never leave the server.
    for (const m of await h.auth.teams.members(vic.req, { teamId: team.id }))
      expect(Object.keys(m).sort()).toEqual(['role', 'teamId', 'userId'])
  })

  it('a team always keeps an owner; removal drops the current team immediately', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    await h.user('vic@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const adaUser = await h.store.findUserByEmail('ada@acme.test')
    const team = await h.auth.teams.create(ada.req, { name: 'Acme' })
    await rejectsWith(
      () => h.auth.teams.removeMember(ada.req, { teamId: team.id, userId: adaUser?.id }),
      'last_admin',
    )
    await rejectsWith(
      () =>
        h.auth.teams.changeRole(ada.req, { teamId: team.id, userId: adaUser?.id, role: 'member' }),
      'last_admin',
    )
    const vic = await h.signedIn('vic@acme.test')
    await h.auth.teams.accept(vic.req, { token: await invite(h, ada, team.id, 'vic@acme.test') })
    const vicId = (await h.store.findUserByEmail('vic@acme.test'))?.id
    expect((await h.auth.teams.current(vic.req))?.id).toBe(team.id)
    await h.auth.teams.removeMember(ada.req, { teamId: team.id, userId: vicId })
    expect(await h.auth.teams.current(vic.req)).toBeNull()
    expect(h.eventsOf('team.member.changed').at(-1)).toMatchObject({ memberId: vicId, role: null })
  })

  it('B-19: a membership that ends (removed or left) takes its team-bound tokens with it', async () => {
    const h = harness({
      store,
      config: { ...config, features: { ...config.features, apiTokens: true } },
    })
    await h.user('ada@acme.test')
    await h.user('vic@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const vic = await h.signedIn('vic@acme.test')
    const adaId = (await h.store.findUserByEmail('ada@acme.test'))?.id ?? ''
    const vicId = (await h.store.findUserByEmail('vic@acme.test'))?.id ?? ''
    const acme = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const globex = await h.auth.teams.create(ada.req, { name: 'Globex' })
    for (const team of [acme, globex])
      await h.auth.teams.accept(vic.req, { token: await invite(h, ada, team.id, 'vic@acme.test') })
    const mint = (userId: string, name: string, teamId?: string) =>
      h.auth.system.createToken({ userId, name, ...(teamId ? { teamId } : {}) })
    await mint(vicId, 'vic acme', acme.id)
    await mint(vicId, 'vic globex', globex.id)
    await mint(vicId, 'vic free')
    await mint(adaId, 'ada acme', acme.id)
    const names = async (userId: string) =>
      (await h.auth.system.listTokens(userId)).map((t) => t.name).sort()

    // Removed by an owner: only vic's Acme token goes.
    await h.auth.teams.removeMember(ada.req, { teamId: acme.id, userId: vicId })
    expect(await names(vicId)).toEqual(['vic free', 'vic globex'])
    expect(await names(adaId)).toEqual(['ada acme'])
    // Leaving: vic's Globex token goes.
    await h.auth.teams.removeMember(vic.req, { teamId: globex.id, userId: vicId })
    expect(await names(vicId)).toEqual(['vic free'])
    // A refused removal (the last owner) deletes nothing.
    await rejectsWith(
      () => h.auth.teams.removeMember(ada.req, { teamId: acme.id, userId: adaId }),
      'last_admin',
    )
    expect(await names(adaId)).toEqual(['ada acme'])
    // The system path too.
    await h.auth.system.setMember({ teamId: acme.id, userId: vicId, role: 'member' })
    await mint(vicId, 'vic acme again', acme.id)
    await h.auth.system.removeMember({ teamId: acme.id, userId: vicId })
    expect(await names(vicId)).toEqual(['vic free'])
    // A membership already gone behind the engine: the owner's remove answers not_found and
    // still deletes the tokens left bound to the team.
    await h.auth.system.setMember({ teamId: acme.id, userId: vicId, role: 'member' })
    await mint(vicId, 'vic acme left over', acme.id)
    await h.store.removeMember(acme.id, vicId)
    await rejectsWith(
      () => h.auth.teams.removeMember(ada.req, { teamId: acme.id, userId: vicId }),
      'not_found',
    )
    expect(await names(vicId)).toEqual(['vic free'])
  })

  it('switching rotates the session and is audited; invitations can be listed and revoked', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const personal = await h.auth.teams.current(ada.req)
    const acme = await h.auth.teams.create(ada.req, { name: 'Acme' })
    expect((await h.auth.teams.list(ada.req)).map((t) => t.name).sort()).toEqual([
      'Acme',
      "ada's team",
    ])
    const before = ada.get('strutvane_session')
    await h.auth.teams.switch(ada.req, { teamId: personal?.id })
    expect(ada.get('strutvane_session')).not.toBe(before)
    expect((await h.auth.teams.current(ada.req))?.id).toBe(personal?.id)
    expect(h.eventsOf('team.switched')).toHaveLength(1)
    const inv = await h.auth.teams.invite(ada.req, {
      teamId: acme.id,
      email: 'z@acme.test',
      role: 'member',
    })
    const token = await h.mailedToken('team-invitation')
    expect(await h.auth.teams.invitations(ada.req, { teamId: acme.id })).toEqual([
      expect.objectContaining({ id: inv.id, email: 'z@acme.test' }),
    ])
    await h.auth.teams.revokeInvitation(ada.req, { teamId: acme.id, invitationId: inv.id })
    await h.user('z@acme.test')
    await rejectsWith(
      async () => h.auth.teams.accept((await h.signedIn('z@acme.test')).req, { token }),
      'invalid_token',
    )
  })

  it("B-05 attack: an owner lists and revokes only their own team's pending invitations", async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    await h.user('bob@globex.test')
    await h.user('vic@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const bob = await h.signedIn('bob@globex.test')
    const acme = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const globex = await h.auth.teams.create(bob.req, { name: 'Globex' })
    const theirs = await h.auth.teams.invite(bob.req, {
      teamId: globex.id,
      email: 'eve@mail.test',
      role: 'member',
    })
    const ours = await h.auth.teams.invite(ada.req, {
      teamId: acme.id,
      email: 'zed@mail.test',
      role: 'member',
    })
    // Listing: never a token, never another team's rows.
    const listed = await h.auth.teams.invitations(ada.req, { teamId: acme.id })
    expect(listed).toEqual([
      { id: ours.id, email: 'zed@mail.test', role: 'member', expiresAt: expect.any(Number) },
    ])
    expect(JSON.stringify(listed)).not.toContain(
      await h.mailedToken('team-invitation', 'zed@mail.test'),
    )
    // Another team's invitation id under our own path is unknown, and stays pending.
    await rejectsWith(
      () => h.auth.teams.revokeInvitation(ada.req, { teamId: acme.id, invitationId: theirs.id }),
      'not_found',
    )
    expect(await h.auth.teams.invitations(bob.req, { teamId: globex.id })).toHaveLength(1)
    // Another team's path: not a member, so not_found (no hint that the team exists).
    await rejectsWith(() => h.auth.teams.invitations(ada.req, { teamId: globex.id }), 'not_found')
    await rejectsWith(
      () => h.auth.teams.revokeInvitation(ada.req, { teamId: globex.id, invitationId: theirs.id }),
      'not_found',
    )
    // A plain member of the team may not list or revoke (owners only).
    const vic = await h.signedIn('vic@acme.test')
    await h.auth.teams.accept(vic.req, { token: await invite(h, ada, acme.id, 'vic@acme.test') })
    await rejectsWith(() => h.auth.teams.invitations(vic.req, { teamId: acme.id }), 'forbidden')
    await rejectsWith(
      () => h.auth.teams.revokeInvitation(vic.req, { teamId: acme.id, invitationId: ours.id }),
      'forbidden',
    )
    // Malformed ids are not_found, never a crash.
    for (const invitationId of [undefined, 42, '', 'x'.repeat(5000)])
      await rejectsWith(
        () => h.auth.teams.revokeInvitation(ada.req, { teamId: acme.id, invitationId }),
        'not_found',
      )
  })

  it('B-05: a revoke is single use, audited, and the link dies; expired invitations are not listed', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const acme = await h.auth.teams.create(ada.req, { name: 'Acme' })
    const inv = await h.auth.teams.invite(ada.req, {
      teamId: acme.id,
      email: 'zed@mail.test',
      role: 'member',
    })
    const token = await h.mailedToken('team-invitation', 'zed@mail.test')
    const results = await Promise.allSettled([
      h.auth.teams.revokeInvitation(ada.req, { teamId: acme.id, invitationId: inv.id }),
      h.auth.teams.revokeInvitation(ada.req, { teamId: acme.id, invitationId: inv.id }),
    ])
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1)
    expect(h.eventsOf('team.invitation.revoked')).toEqual([
      expect.objectContaining({ teamId: acme.id, invitationId: inv.id }),
    ])
    await h.user('zed@mail.test')
    await rejectsWith(
      async () => h.auth.teams.accept((await h.signedIn('zed@mail.test')).req, { token }),
      'invalid_token',
    )
    // Expired: no longer listed (its link no longer works either).
    await h.auth.teams.invite(ada.req, { teamId: acme.id, email: 'old@mail.test', role: 'member' })
    expect(await h.auth.teams.invitations(ada.req, { teamId: acme.id })).toHaveLength(1)
    h.clock.advance(8 * 24 * 60 * 60 * 1000)
    const again = await h.signedIn('ada@acme.test')
    expect(await h.auth.teams.invitations(again.req, { teamId: acme.id })).toEqual([])
  })

  it('B-09: a new team takes the slug it is given; a taken slug is refused', async () => {
    const h = harness({ store, config })
    await h.user('ada@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const team = await h.auth.teams.create(ada.req, { name: 'Acme', slug: 'acme-hq' })
    expect(team.slug).toBe('acme-hq')
    const err = await rejectsWith(
      () => h.auth.teams.create(ada.req, { name: 'Other', slug: 'acme-hq' }),
      'validation_failed',
    )
    expect((err as unknown as { issues: unknown }).issues).toEqual([
      expect.objectContaining({ field: 'slug', code: 'taken' }),
    ])
  })

  it('B-06: the invitation mail links to links.invitationPath on the app', async () => {
    const h = harness({ store, config: { ...config, links: { invitationPath: '/join/' } } })
    await h.user('ada@acme.test')
    const ada = await h.signedIn('ada@acme.test')
    const acme = await h.auth.teams.create(ada.req, { name: 'Acme' })
    await h.auth.teams.invite(ada.req, { teamId: acme.id, email: 'zed@mail.test', role: 'member' })
    const mail = await h.mail('team-invitation', 'zed@mail.test')
    expect(mail.kind === 'team-invitation' && mail.url).toMatch(/^http:\/\/[^/]+\/join\/[^/]+$/)
  })

  it('teams off: current() is null and every team route is not_found', async () => {
    const h = harness({ store })
    await h.user()
    const b = await h.signedIn('ada@acme.test')
    expect(await h.auth.teams.current(b.req)).toBeNull()
    await rejectsWith(() => h.auth.teams.create(b.req, { name: 'x' }), 'not_found')
    await rejectsWith(() => h.auth.teams.accept(new Browser().req, { token: 'x' }), 'not_found')
  })
})
