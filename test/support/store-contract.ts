/**
 * The store contract: the behaviour every {@link AuthStore} must show (single use, owner scoping,
 * unique emails and slugs, integer user ids, millisecond times). One list, run on every engine: the
 * unit suite on memory, SQLite and PGlite (`test/engine/store-contract.test.ts`), the integration
 * suite on real MySQL 8.4 and MariaDB 11.4 (`test/integration/mysql-identity.test.ts`).
 *
 * `make` returns a store on an empty database (a fresh one, or one emptied first).
 *
 * @module
 */
import { expect, it } from 'vitest'
import type {
  AuthStore,
  PasskeyRecord,
  SessionRecord,
  UserRecord,
  WaysIn,
} from '../../src/engine/ports/store.ts'
import { isUserId } from '../../src/engine/tokens/formats.ts'
import { START } from '../engine/helpers/harness.ts'

/** A user id proposal (the SQL stores use their own integer key instead). */
export const UUID_1 = '00000000-0000-4000-8000-000000000001'
/** A membership id as a store makes one (a lowercase version 4 UUID), for token rows (auth#32). */
export const MEMBERSHIP_A: string = '6f1c3a52-8d0e-4b7a-9c21-5e4f3a2b1c0d'
/** What every membership id a store makes looks like. */
export const UUID_V4: RegExp =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

/** A user row with nothing set. */
export const user = (id: string, email: string): UserRecord => ({
  id,
  email,
  name: 'n',
  passwordHash: null,
  emailVerifiedAt: null,
  twoFactorSecret: null,
  twoFactorConfirmedAt: null,
  twoFactorLastStep: null,
  currentTeamId: null,
  createdAt: START,
})

/**
 * The store's guarded passkey removal (optional on the port in 0.5.x; every built-in store has
 * it, and the contract requires it).
 */
export function removeKeeping(s: AuthStore): NonNullable<AuthStore['deletePasskeyKeepingSignIn']> {
  const remove = s.deletePasskeyKeepingSignIn
  if (remove === undefined) throw new Error('this store has no deletePasskeyKeepingSignIn')
  return remove.bind(s)
}

/** A passkey row for `userId` (ids and credential ids derived from `id`). */
export const passkey = (userId: string, id: string): PasskeyRecord => ({
  id,
  userId,
  name: id,
  credentialId: `cred-${id}`,
  publicKey: 'k',
  counter: 0,
  transports: [],
  backedUp: false,
  createdAt: START,
  lastUsedAt: null,
})

let proposals = 0
/** A fresh user id proposal (the memory store keeps it; SQL stores use their own key). */
const nextUuid = (): string =>
  `00000000-0000-4000-8000-${(++proposals).toString(16).padStart(12, '0')}`

/** A user with `count` passkeys (`<prefix>-1` …) and, when `password`, a password hash. */
export async function userWithPasskeys(
  s: AuthStore,
  email: string,
  count: number,
  password: boolean,
  prefix = 'pk',
): Promise<string> {
  const created = await s.createUser({
    ...user(nextUuid(), email),
    passwordHash: password ? '$scrypt$fake' : null,
  })
  const id = created?.id ?? ''
  for (let i = 1; i <= count; i++) await s.addPasskey(passkey(id, `${prefix}-${i}`))
  return id
}

/** An active session row with `method`. */
export const session = (digest: string, userId: string, method: string): SessionRecord => ({
  digest,
  userId,
  state: 'active',
  createdAt: START,
  lastSeenAt: START,
  expiresAt: START + 60_000,
  idleMs: 60_000,
  remember: false,
  // A value this version may not know (written by a newer auth): the cast is the point.
  method: method as SessionRecord['method'],
  passwordConfirmedAt: null,
  impersonatorId: null,
  ip: null,
  userAgent: null,
})

/** Register the contract's tests in the current `describe`. */
export function storeContract(make: () => AuthStore | Promise<AuthStore>): void {
  it('emails are unique; createUser reports a conflict instead of throwing', async () => {
    const s = await make()
    expect(await s.createUser(user('u1', 'a@b.io'))).toBeDefined()
    expect(await s.createUser(user('u2', 'a@b.io'))).toBeUndefined()
  })

  it('advanceTotpStep only moves forward', async () => {
    const s = await make()
    const id = (await s.createUser(user(UUID_1, 'a@b.io')))?.id ?? ''
    expect(await s.advanceTotpStep(id, 10)).toBe(true)
    expect(await s.advanceTotpStep(id, 10)).toBe(false)
    expect(await s.advanceTotpStep(id, 9)).toBe(false)
    expect(await s.advanceTotpStep(id, 11)).toBe(true)
    expect(await s.advanceTotpStep('missing', 1)).toBe(false)
  })

  it('user ids are the store\'s (the users table key); malformed ids are "not found", never an error', async () => {
    const s = await make()
    const created = await s.createUser(user(UUID_1, 'a@b.io'))
    expect(created !== undefined && isUserId(created.id)).toBe(true)
    expect((await s.findUserById(created?.id ?? ''))?.email).toBe('a@b.io')
    for (const bad of ['abc', '1; DROP TABLE users', '01', '-1', '1.5', '9223372036854775808', ''])
      expect(await s.findUserById(bad), bad).toBeUndefined()
    expect(await s.listUserRoles('abc')).toEqual([])
    await s.updateUser('abc', { name: 'x' })
    expect(await s.advanceTotpStep('abc', 1)).toBe(false)
  })

  it("user times round-trip to the millisecond (stored as the framework's timestamps)", async () => {
    const s = await make()
    const created = await s.createUser({ ...user(UUID_1, 'a@b.io'), emailVerifiedAt: START + 7 })
    const id = created?.id ?? ''
    expect(created?.createdAt).toBe(START)
    expect(created?.emailVerifiedAt).toBe(START + 7)
    await s.updateUser(id, { twoFactorConfirmedAt: START + 9, emailVerifiedAt: null, name: 'Ada' })
    const after = await s.findUserById(id)
    expect(after?.twoFactorConfirmedAt).toBe(START + 9)
    expect(after?.emailVerifiedAt).toBeNull()
    expect(after?.name).toBe('Ada')
  })

  it('roles belong to the user row', async () => {
    const s = await make()
    const id = (await s.createUser(user(UUID_1, 'a@b.io')))?.id ?? ''
    await s.setUserRoles(id, ['admin', 'admin', 'member'])
    expect(await s.listUserRoles(id)).toEqual(['admin', 'member'])
    await s.setUserRoles(id, [])
    expect(await s.listUserRoles(id)).toEqual([])
  })

  it('0.5.7: the credentials epoch counts up per user and round-trips on sessions and tokens', async () => {
    const s = await make()
    const ada = (await s.createUser(user('u1', 'ada@b.io')))?.id ?? ''
    const bea = (await s.createUser(user('u2', 'bea@b.io')))?.id ?? ''
    expect((await s.findUserById(ada))?.credentialsEpoch ?? 0).toBe(0)
    expect(await s.bumpCredentialsEpoch?.(ada)).toBe(1)
    expect(await s.bumpCredentialsEpoch?.(ada)).toBe(2)
    expect((await s.findUserById(ada))?.credentialsEpoch).toBe(2)
    expect((await s.findUserById(bea))?.credentialsEpoch ?? 0).toBe(0)
    expect(await s.bumpCredentialsEpoch?.('999999')).toBeUndefined()
    await s.createSession({ ...session('d'.repeat(64), ada, 'password'), credentialsEpoch: 2 })
    await s.createSession(session('e'.repeat(64), bea, 'password'))
    expect((await s.findSession('d'.repeat(64)))?.credentialsEpoch).toBe(2)
    expect((await s.findSession('e'.repeat(64)))?.credentialsEpoch ?? 0).toBe(0)
    await s.updateSession('e'.repeat(64), { credentialsEpoch: 5 })
    expect((await s.findSession('e'.repeat(64)))?.credentialsEpoch).toBe(5)
    await s.addToken({
      id: '00000000-0000-4000-8000-0000000000e1',
      userId: ada,
      name: 'CI',
      digest: 'f'.repeat(64),
      abilities: ['*'],
      createdAt: START,
      lastUsedAt: null,
      expiresAt: null,
      credentialsEpoch: 2,
    })
    expect((await s.findTokenByDigest('f'.repeat(64)))?.credentialsEpoch).toBe(2)
  })

  it('RFC-0030: listUserIdsWithRole lists the holders of a role, byte-exact, ordered by id', async () => {
    const s = await make()
    const ids: string[] = []
    for (const [n, roles] of [
      [1, ['admin']],
      [2, ['member']],
      [3, ['admin', 'member']],
      [4, ['Admin']],
      [5, ['admin ']],
    ] as const) {
      const id = (await s.createUser(user(`u${n}`, `u${n}@b.io`)))?.id ?? ''
      await s.setUserRoles(id, roles)
      ids.push(id)
    }
    const admins = (await s.listUserIdsWithRole?.('admin')) ?? []
    expect([...admins].sort()).toEqual([ids[0], ids[2]].sort())
    // Ordered the stores' way: shorter ids first, then byte-wise (numeric ids sort as numbers).
    expect(admins).toEqual(
      [...admins].sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0)),
    )
    expect(await s.listUserIdsWithRole?.('nobody')).toEqual([])
  })

  it('a passkey with a 1024-character credential id (the WebAuthn maximum) is stored and found', async () => {
    const s = await make()
    const credentialId = 'A'.repeat(1024)
    await s.addPasskey({
      id: 'p-long',
      userId: 'u1',
      name: 'x',
      credentialId,
      publicKey: 'k',
      counter: 0,
      transports: ['usb'],
      backedUp: true,
      createdAt: 1,
      lastUsedAt: null,
    })
    expect((await s.findPasskeyByCredentialId(credentialId))?.id).toBe('p-long')
    expect(await s.findPasskeyByCredentialId(`${credentialId.slice(1)}B`)).toBeUndefined()
  })

  it('one-time records are single-use and separated by purpose', async () => {
    const s = await make()
    await s.putOneTime({
      digest: 'd',
      purpose: 'password-reset',
      userId: 'u1',
      payload: { a: 'b' },
      createdAt: 1,
      expiresAt: 2,
    })
    expect(await s.findOneTime('d', 'email-link')).toBeUndefined()
    expect((await s.findOneTime('d', 'password-reset'))?.payload).toEqual({ a: 'b' })
    expect(await s.consumeOneTime('d', 'password-reset')).toBeDefined()
    expect(await s.consumeOneTime('d', 'password-reset')).toBeUndefined()
  })

  it('recovery codes, tokens and passkeys are owner-scoped', async () => {
    const s = await make()
    await s.replaceRecoveryCodes('u1', ['c1', 'c2'])
    expect(await s.consumeRecoveryCode('u2', 'c1')).toBe(false)
    expect(await s.consumeRecoveryCode('u1', 'c1')).toBe(true)
    expect(await s.consumeRecoveryCode('u1', 'c1')).toBe(false)
    expect(await s.countRecoveryCodes('u1')).toBe(1)
    await s.addToken({
      id: 't1',
      userId: 'u1',
      name: 'x',
      digest: 'td',
      abilities: ['*'],
      createdAt: 1,
      lastUsedAt: null,
      expiresAt: null,
    })
    expect(await s.deleteToken('u2', 't1')).toBe(false)
    expect(await s.findTokenByDigest('td')).toBeDefined()
    expect(await s.deleteToken('u1', 't1')).toBe(true)
    await s.addPasskey({
      id: 'p1',
      userId: 'u1',
      name: 'x',
      credentialId: 'c',
      publicKey: 'k',
      counter: 0,
      transports: [],
      backedUp: false,
      createdAt: 1,
      lastUsedAt: null,
    })
    expect(await s.deletePasskey('u2', 'p1')).toBe(false)
    expect(await s.deletePasskey('u1', 'p1')).toBe(true)
  })

  it('B-19: a token bound to a team keeps its team; an unbound one reads as no team', async () => {
    const s = await make()
    const base = {
      userId: 'u1',
      name: 'x',
      abilities: ['*'],
      createdAt: 1,
      lastUsedAt: null,
      expiresAt: null,
    } as const
    await s.addToken({ ...base, id: 't-free', digest: 'd-free' })
    await s.addToken({ ...base, id: 't-null', digest: 'd-null', teamId: null })
    await s.addToken({
      ...base,
      id: 't-team',
      digest: 'd-team',
      teamId: UUID_1,
      teamMembershipId: MEMBERSHIP_A,
      // Legacy (0.5.3 to 0.5.7): never written any more, so it reads back as nothing.
      teamMemberSeq: 42,
    })
    expect((await s.findTokenByDigest('d-team'))?.teamMembershipId).toBe(MEMBERSHIP_A)
    expect((await s.findTokenByDigest('d-team'))?.teamMemberSeq ?? null).toBeNull()
    expect((await s.findTokenByDigest('d-free'))?.teamMembershipId ?? null).toBeNull()
    expect((await s.findTokenByDigest('d-free'))?.teamMemberSeq ?? null).toBeNull()
    expect((await s.findTokenByDigest('d-free'))?.teamId ?? null).toBeNull()
    expect((await s.findTokenByDigest('d-null'))?.teamId ?? null).toBeNull()
    expect((await s.findTokenByDigest('d-team'))?.teamId).toBe(UUID_1)
    const listed = await s.listTokens('u1')
    expect(Object.fromEntries(listed.map((t) => [t.id, t.teamId ?? null]))).toEqual({
      't-free': null,
      't-null': null,
      't-team': UUID_1,
    })
  })

  it('B-19: removeMemberWithTokens ends a membership and its team-bound tokens together', async () => {
    const s = await make()
    const OTHER_TEAM = '00000000-0000-4000-8000-000000000002'
    await s.createTeam(
      { id: UUID_1, name: 'Acme', slug: 'acme', personal: false, createdAt: 1 },
      { teamId: UUID_1, userId: 'u1', role: 'owner' },
    )
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    const token = (id: string, userId: string, teamId?: string) => ({
      id,
      userId,
      name: id,
      digest: `d-${id}`,
      abilities: ['*'],
      createdAt: 1,
      lastUsedAt: null,
      expiresAt: null,
      ...(teamId ? { teamId, teamMembershipId: MEMBERSHIP_A } : {}),
    })
    await s.addToken(token('a', 'u2', UUID_1))
    await s.addToken(token('b', 'u2', OTHER_TEAM))
    await s.addToken(token('c', 'u2'))
    await s.addToken(token('d', 'u1', UUID_1))
    const ids = async (userId: string) => (await s.listTokens(userId)).map((t) => t.id).sort()
    // The last owner cannot go: nothing changes.
    expect(await s.removeMemberWithTokens(UUID_1, 'u1')).toBe('last-admin')
    expect(await s.findMember(UUID_1, 'u1')).toBeDefined()
    expect(await ids('u1')).toEqual(['d'])
    // Not a member: nothing changes.
    expect(await s.removeMemberWithTokens(UUID_1, 'u3')).toBe('not-found')
    // The member goes with their tokens bound to this team only.
    expect(await s.removeMemberWithTokens(UUID_1, 'u2')).toBe('ok')
    expect(await s.findMember(UUID_1, 'u2')).toBeUndefined()
    expect(await ids('u2')).toEqual(['b', 'c'])
    expect(await ids('u1')).toEqual(['d'])
    expect(await s.removeMemberWithTokens(UUID_1, 'u2')).toBe('not-found')
  })

  it("B-19: deleteTeamTokens deletes only that user's tokens bound to that team", async () => {
    const s = await make()
    const token = (id: string, userId: string, teamId?: string) => ({
      id,
      userId,
      name: id,
      digest: `d-${id}`,
      abilities: ['*'],
      createdAt: 1,
      lastUsedAt: null,
      expiresAt: null,
      ...(teamId ? { teamId, teamMembershipId: MEMBERSHIP_A } : {}),
    })
    const OTHER_TEAM = '00000000-0000-4000-8000-000000000002'
    await s.addToken(token('a', 'u1', UUID_1))
    await s.addToken(token('b', 'u1', OTHER_TEAM))
    await s.addToken(token('c', 'u1'))
    await s.addToken(token('d', 'u2', UUID_1))
    expect(await s.deleteTeamTokens('u1', UUID_1)).toBe(1)
    expect(await s.deleteTeamTokens('u1', UUID_1)).toBe(0)
    expect((await s.listTokens('u1')).map((t) => t.id).sort()).toEqual(['b', 'c'])
    expect((await s.listTokens('u2')).map((t) => t.id)).toEqual(['d'])
  })

  it('auth#32: a membership keeps its random id through role changes; removed and added back, it gets a new one', async () => {
    const s = await make()
    const team = { id: UUID_1, name: 'Acme', slug: 'acme', personal: false, createdAt: 1 }
    await s.createTeam(team, { teamId: UUID_1, userId: 'u1', role: 'owner' })
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    const owner = (await s.findMember(UUID_1, 'u1'))?.membershipId
    const first = (await s.findMember(UUID_1, 'u2'))?.membershipId
    expect(owner).toMatch(UUID_V4)
    expect(first).toMatch(UUID_V4)
    expect(owner).not.toBe(first)
    // Every way a role changes keeps the id.
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'viewer' })
    expect(await s.changeMemberRole(UUID_1, 'u2', 'owner')).toBe('ok')
    expect(await s.renameTeamRole('owner', 'admin')).toBeGreaterThan(0)
    expect((await s.findMember(UUID_1, 'u2'))?.membershipId).toBe(first)
    expect((await s.listMembers(UUID_1)).find((m) => m.userId === 'u2')?.membershipId).toBe(first)
    expect((await s.listUserTeams('u2'))[0]?.membershipId).toBe(first)
    expect((await s.findMember(UUID_1, 'u1'))?.membershipId).toBe(owner)
    // A caller can never choose the id: the store makes it.
    await s.putMember({ teamId: UUID_1, userId: 'u3', role: 'member', membershipId: first })
    const third = (await s.findMember(UUID_1, 'u3'))?.membershipId
    expect(third).toMatch(UUID_V4)
    expect(third).not.toBe(first)
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member', membershipId: third })
    expect((await s.findMember(UUID_1, 'u2'))?.membershipId).toBe(first)
    // Removed (either way) and added back: a new id, never one seen before.
    const seen = new Set([owner, first, third])
    await s.removeMember(UUID_1, 'u2')
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    const again = (await s.findMember(UUID_1, 'u2'))?.membershipId
    expect(again).toMatch(UUID_V4)
    expect(seen.has(again)).toBe(false)
    seen.add(again)
    expect(await s.removeMemberWithTokens(UUID_1, 'u2')).toBe('ok')
    await s.putMember({ teamId: UUID_1, userId: 'u2', role: 'member' })
    const fourth = (await s.findMember(UUID_1, 'u2'))?.membershipId
    expect(fourth).toMatch(UUID_V4)
    expect(seen.has(fourth)).toBe(false)
  })

  it('auth#32: ensureMembershipId answers the stored id, and nothing for a non-member', async () => {
    const s = await make()
    const team = { id: UUID_1, name: 'Acme', slug: 'acme', personal: false, createdAt: 1 }
    await s.createTeam(team, { teamId: UUID_1, userId: 'u1', role: 'owner' })
    const stored = (await s.findMember(UUID_1, 'u1'))?.membershipId
    expect(await s.ensureMembershipId?.(UUID_1, 'u1')).toBe(stored)
    expect(await s.ensureMembershipId?.(UUID_1, 'u1')).toBe(stored)
    expect(await s.ensureMembershipId?.(UUID_1, 'nobody')).toBeUndefined()
    expect(
      await s.ensureMembershipId?.('00000000-0000-4000-8000-000000000009', 'u1'),
    ).toBeUndefined()
    expect(await s.findMember(UUID_1, 'nobody')).toBeUndefined()
  })

  it('team slugs are unique: a taken slug creates nothing and resolves false', async () => {
    const s = await make()
    const owner = (teamId: string) => ({ teamId, userId: 'u1', role: 'admin' })
    expect(
      await s.createTeam(
        { id: 'a', name: 'A', slug: 'acme', personal: false, createdAt: 1 },
        owner('a'),
      ),
    ).toBe(true)
    expect(
      await s.createTeam(
        { id: 'b', name: 'B', slug: 'acme', personal: false, createdAt: 1 },
        owner('b'),
      ),
    ).toBe(false)
    expect(await s.findTeam('b')).toBeUndefined()
    expect(await s.findMember('b', 'u1')).toBeUndefined()
    expect((await s.findTeamBySlug('acme'))?.id).toBe('a')
    expect(await s.findTeamBySlug('ACME')).toBeUndefined()
    // Slug-less teams never collide with each other.
    for (const id of ['c', 'd'])
      expect(
        await s.createTeam({ id, name: id, slug: null, personal: true, createdAt: 1 }, owner(id)),
      ).toBe(true)
  })

  it('invitations are consumed once', async () => {
    const s = await make()
    await s.createTeam(
      { id: 't', name: 'T', slug: null, personal: false, createdAt: 1 },
      { teamId: 't', userId: 'u1', role: 'admin' },
    )
    await s.addInvitation({
      id: 'i',
      teamId: 't',
      email: 'x@y.io',
      role: 'member',
      digest: 'g',
      invitedBy: 'u1',
      createdAt: 1,
      expiresAt: 2,
    })
    expect(await s.consumeInvitation('i')).toBeDefined()
    expect(await s.consumeInvitation('i')).toBeUndefined()
  })

  it('emails, digests, slugs and roles match byte for byte (no case- or accent-insensitive collation)', async () => {
    const s = await make()
    const created = await s.createUser(user(UUID_1, 'jose@b.io'))
    expect(await s.findUserByEmail('JOSE@b.io')).toBeUndefined()
    expect(await s.findUserByEmail('jos\u00e9@b.io')).toBeUndefined()
    expect((await s.findUserByEmail('jose@b.io'))?.id).toBe(created?.id)
    await s.addToken({
      id: 't1',
      userId: 'u1',
      name: 'x',
      digest: 'aBcD',
      abilities: [],
      createdAt: 1,
      lastUsedAt: null,
      expiresAt: null,
    })
    expect(await s.findTokenByDigest('abcd')).toBeUndefined()
    expect((await s.findTokenByDigest('aBcD'))?.id).toBe('t1')
    await s.putOneTime({
      digest: 'xY',
      purpose: 'password-reset',
      userId: 'u1',
      payload: {},
      createdAt: 1,
      expiresAt: 2,
    })
    expect(await s.consumeOneTime('xy', 'password-reset')).toBeUndefined()
    expect(await s.consumeOneTime('xY', 'password-reset')).toBeDefined()
    await s.createTeam(
      { id: 'tm', name: 'T', slug: 'team', personal: false, createdAt: 1 },
      { teamId: 'tm', userId: 'u1', role: 'owner' },
    )
    expect(await s.findTeamBySlug('TEAM')).toBeUndefined()
    expect(await s.findMember('TM', 'u1')).toBeUndefined()
    expect(await s.renameTeamRole('OWNER', 'admin')).toBe(0)
    expect((await s.findMember('tm', 'u1'))?.role).toBe('owner')
  })

  it('the last owner of a team cannot be demoted or removed; another owner makes it possible', async () => {
    const s = await make()
    await s.createTeam(
      { id: 'tm', name: 'T', slug: null, personal: false, createdAt: 1 },
      { teamId: 'tm', userId: 'u1', role: 'owner' },
    )
    expect(await s.changeMemberRole('tm', 'u1', 'member')).toBe('last-admin')
    expect(await s.changeMemberRole('tm', 'u1', null)).toBe('last-admin')
    expect(await s.changeMemberRole('tm', 'nobody', 'member')).toBe('not-found')
    await s.putMember({ teamId: 'tm', userId: 'u2', role: 'owner' })
    expect(await s.changeMemberRole('tm', 'u1', 'member')).toBe('ok')
    expect((await s.findMember('tm', 'u1'))?.role).toBe('member')
    expect(await s.changeMemberRole('tm', 'u2', null)).toBe('last-admin')
    expect(await s.changeMemberRole('tm', 'u1', null)).toBe('ok')
    expect((await s.listMembers('tm')).map((m) => m.userId)).toEqual(['u2'])
  })

  it('auth#35: a passkey is removed only while another counted way to sign in remains', async () => {
    const s = await make()
    // Passwordless, two passkeys: the first goes, the last is refused and stays.
    const ada = await userWithPasskeys(s, 'ada@acme.test', 2, false, 'ada')
    expect(await removeKeeping(s)(ada, 'ada-1', ['password', 'passkey'])).toBe('ok')
    expect(await removeKeeping(s)(ada, 'ada-2', ['password', 'passkey'])).toBe(
      'last-sign-in-method',
    )
    expect((await s.listPasskeys(ada)).map((p) => p.id)).toEqual(['ada-2'])
    // Gone already, someone else's, or an id that cannot be a user: not found, nothing changes.
    expect(await removeKeeping(s)(ada, 'ada-1', ['passkey'])).toBe('not-found')
    const bob = await userWithPasskeys(s, 'bob@acme.test', 2, true, 'bob')
    expect(await removeKeeping(s)(bob, 'ada-2', ['password', 'passkey'])).toBe('not-found')
    expect(await removeKeeping(s)('not-a-user', 'ada-2', ['passkey'])).toBe('not-found')
    expect((await s.listPasskeys(ada)).map((p) => p.id)).toEqual(['ada-2'])
    // A password counts when it is counted: Bob can remove both passkeys.
    expect(await removeKeeping(s)(bob, 'bob-1', ['password', 'passkey'])).toBe('ok')
    expect(await removeKeeping(s)(bob, 'bob-2', ['password', 'passkey'])).toBe('ok')
    expect(await s.listPasskeys(bob)).toEqual([])
  })

  it('auth#35: a password that is not counted (password sign-in off) is no way in', async () => {
    const s = await make()
    const cy = await userWithPasskeys(s, 'cy@acme.test', 1, true, 'cy')
    expect(await removeKeeping(s)(cy, 'cy-1', ['passkey'])).toBe('last-sign-in-method')
    expect(await removeKeeping(s)(cy, 'cy-1', [])).toBe('last-sign-in-method')
    expect((await s.listPasskeys(cy)).map((p) => p.id)).toEqual(['cy-1'])
    expect(await removeKeeping(s)(cy, 'cy-1', ['password'])).toBe('ok')
  })

  it("auth#35: allowLast removes the last way in under the same lock and says so ('ok-last')", async () => {
    const s = await make()
    const dee = await userWithPasskeys(s, 'dee@acme.test', 2, false, 'dee')
    const remove = removeKeeping(s)
    expect(await remove(dee, 'dee-1', ['password', 'passkey'], { allowLast: true })).toBe('ok')
    expect(await remove(dee, 'dee-2', ['password', 'passkey'], { allowLast: true })).toBe('ok-last')
    expect(await s.listPasskeys(dee)).toEqual([])
    expect(await remove(dee, 'dee-2', ['passkey'], { allowLast: true })).toBe('not-found')
  })

  it("auth#36: a session method this version does not know reads as 'unknown', never throws", async () => {
    const s = await make()
    await s.createSession(session('d-social', 'u1', 'social'))
    await s.createSession(session('d-pass', 'u1', 'passkey'))
    expect((await s.findSession('d-social'))?.method).toBe('unknown')
    expect((await s.findSession('d-pass'))?.method).toBe('passkey')
    const listed = await s.listUserSessions('u1')
    expect(listed.map((x) => x.method).sort()).toEqual(['passkey', 'unknown'])
  })

  it('auth#36: a copy of a session read as unknown writes the stored value back, never the literal', async () => {
    const s = await make()
    await s.createSession(session('d-newer', 'u1', 'social'))
    const read = await s.findSession('d-newer')
    expect(read).toMatchObject({ method: 'unknown', storedMethod: 'social' })
    if (read === undefined) throw new Error('expected the session')
    // What rotation, a second factor and impersonation do: a new row from the record read.
    await s.createSession({ ...read, digest: 'd-copy' })
    expect(await s.findSession('d-copy')).toMatchObject({
      method: 'unknown',
      storedMethod: 'social',
    })
    // A known method carries no stored text.
    await s.createSession(session('d-known', 'u1', 'password'))
    expect((await s.findSession('d-known'))?.storedMethod).toBeUndefined()
  })
  it('RFC-0030: credentialImpact counts what a downgrade affects, numbers only', async () => {
    const s = await make()
    const impact = (before: WaysIn, after: WaysIn) => {
      if (s.credentialImpact === undefined) throw new Error('this store has no credentialImpact')
      return s.credentialImpact({ before, after, now: 1_000 })
    }
    const ways = (password: boolean, passkeys: boolean, emailLink = false): WaysIn => ({
      password,
      passkeys,
      emailLink,
    })
    // Empty database: every count is zero.
    expect(await impact(ways(true, true), ways(true, false))).toEqual({
      twoFactorUsers: 0,
      passkeyUsers: 0,
      strandedUsers: 0,
      liveTokens: 0,
      teams: 0,
      teamMembers: 0,
    })
    // Ada: password + 1 passkey. Bo: passkey only. Cy: password only, with confirmed 2FA.
    const ada = await userWithPasskeys(s, 'ada@acme.test', 1, true, 'ada')
    const bo = await userWithPasskeys(s, 'bo@acme.test', 2, false, 'bo')
    expect(bo).toMatch(/^\d+$|^[0-9a-f-]{36}$/)
    const cy = await userWithPasskeys(s, 'cy@acme.test', 0, true, 'cy')
    await s.updateUser(cy, { twoFactorSecret: 'enc', twoFactorConfirmedAt: 5 })
    // A secret without confirmation is an enrolment that never finished: not counted.
    await s.updateUser(ada, { twoFactorSecret: 'enc' })
    const token = (id: string, userId: string, expiresAt: number | null) =>
      s.addToken({
        id,
        userId,
        name: id,
        digest: `d-${id}`,
        abilities: ['*'],
        createdAt: 1,
        lastUsedAt: null,
        expiresAt,
      })
    await token('t-live', ada, null)
    await token('t-later', bo, 2_000)
    await token('t-expired', cy, 1_000)
    await s.createTeam(
      { id: UUID_1, name: 'Acme', slug: 'acme', personal: false, createdAt: 1 },
      { teamId: UUID_1, userId: ada, role: 'owner' },
    )
    const off = await impact(ways(true, true), ways(true, false))
    expect(off).toEqual({
      twoFactorUsers: 1,
      passkeyUsers: 2,
      // Turning passkeys off strands Bo (no password); Ada and Cy keep their password.
      strandedUsers: 1,
      liveTokens: 2,
      teams: 1,
      teamMembers: 1,
    })
    // Turning passwords off strands Cy only (Ada and Bo keep a passkey).
    expect((await impact(ways(true, true), ways(false, true))).strandedUsers).toBe(1)
    // Email links on afterwards: nobody is ever stranded.
    expect((await impact(ways(true, true), ways(false, false, true))).strandedUsers).toBe(0)
    // Nobody who had no way in before counts as stranded by the switch.
    expect((await impact(ways(false, false), ways(false, false))).strandedUsers).toBe(0)
    expect((await impact(ways(false, true), ways(false, false))).strandedUsers).toBe(2)
  })

  it('RFC-0030: listAllTokens lists every token by id and owner, no secret', async () => {
    const s = await make()
    if (s.listAllTokens === undefined) throw new Error('this store has no listAllTokens')
    expect(await s.listAllTokens()).toEqual([])
    for (const [id, userId] of [
      ['t1', 'u1'],
      ['t2', 'u2'],
    ] as const)
      await s.addToken({
        id,
        userId,
        name: id,
        digest: `d-${id}`,
        abilities: ['*'],
        createdAt: 1,
        lastUsedAt: null,
        expiresAt: null,
      })
    const listed = await s.listAllTokens()
    expect([...listed].sort((a, b) => a.id.localeCompare(b.id))).toEqual([
      { id: 't1', userId: 'u1' },
      { id: 't2', userId: 'u2' },
    ])
  })
}
