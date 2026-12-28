/**
 * The operator recovery operations behind `node strut auth:recover` (RFC-0030 §5), on every store:
 * `usersWithRole`, `accountSecurity`, `resetSecondFactors` and `signOutEverywhere`.
 *
 * The rules (services/system.ts): a reset of second factors removes TOTP, recovery codes and every
 * passkey, and signs every device and token out, because those factors may be in the attacker's
 * hands; it is refused (nothing written) when it would leave the account with no way in. A
 * sign-out ends every session (remembered too) and token but keeps every factor. Both mail the
 * owner what was removed, and both go through the engine's one `removeCredentials`.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import type { UserRecord } from '../../src/engine/ports/store.ts'
import { Browser, type Harness, harness, PASSWORD, STORES } from './helpers/harness.ts'

const features = { apiTokens: true, passkeys: true, twoFactor: true }
const passkeys = { rpId: 'localhost', rpName: 'Acme', origins: ['http://localhost:3000'] }
const hex = (): string => randomBytes(32).toString('hex')

/** A remembered session, a token, a passkey, a confirmed TOTP and two recovery codes. */
async function seed(h: Harness, user: UserRecord) {
  const now = h.clock.now()
  const ids = { session: hex(), token: hex(), credentialId: randomBytes(16).toString('base64url') }
  await h.store.createSession({
    digest: ids.session,
    userId: user.id,
    state: 'active',
    createdAt: now,
    lastSeenAt: now,
    expiresAt: now + 30 * 86_400_000,
    idleMs: 30 * 86_400_000,
    remember: true,
    method: 'password',
    passwordConfirmedAt: null,
    impersonatorId: null,
    ip: null,
    userAgent: null,
  })
  await h.store.addToken({
    id: randomUUID(),
    userId: user.id,
    name: 'CI token',
    digest: ids.token,
    abilities: ['*'],
    createdAt: now,
    lastUsedAt: null,
    expiresAt: now + 86_400_000,
  })
  await h.store.addPasskey({
    id: randomUUID(),
    userId: user.id,
    name: 'Laptop key',
    credentialId: ids.credentialId,
    publicKey: 'AA',
    counter: 0,
    transports: [],
    backedUp: false,
    createdAt: now,
    lastUsedAt: null,
  })
  await h.store.updateUser(user.id, {
    twoFactorSecret: 'sealed-secret-placeholder',
    twoFactorConfirmedAt: now,
    twoFactorLastStep: null,
  })
  await h.store.replaceRecoveryCodes(user.id, [hex(), hex()])
  return ids
}

describe.each(STORES)('operator recovery (%s store)', (store) => {
  it('usersWithRole lists exactly the holders of the role, ordered by id', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const a = await h.user('a@acme.test', { roles: ['admin'] })
    await h.user('b@acme.test', { roles: ['member'] })
    const c = await h.user('c@acme.test', { roles: ['admin', 'member'] })
    // (Byte-exact matching of near misses such as 'Admin' is in the store contract.)
    const admins = await h.auth.system.usersWithRole('admin')
    expect(admins?.map((u) => u.email).sort()).toEqual([a.email, c.email])
    expect(admins?.map((u) => u.id)).toEqual(admins?.map((u) => u.id).sort(byId))
    expect(await h.auth.system.usersWithRole('nobody')).toEqual([])
  })

  it('usersWithRole is undefined when the store cannot list by role (an older custom store)', async () => {
    const h = harness({
      store,
      wrapStore: (s) => {
        const { listUserIdsWithRole: _dropped, ...rest } = s
        return Object.assign(Object.create(Object.getPrototypeOf(s)), rest)
      },
    })
    await h.user('a@acme.test', { roles: ['admin'] })
    expect(await h.auth.system.usersWithRole('admin')).toBeUndefined()
  })

  it('accountSecurity reports roles, password, two-factor and passkeys', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const ada = await h.user('ada@acme.test', { roles: ['member', 'admin'] })
    expect(await h.auth.system.accountSecurity(ada.id)).toMatchObject({
      roles: ['admin', 'member'],
      password: true,
      twoFactor: false,
      passkeys: 0,
    })
    await seed(h, ada)
    expect(await h.auth.system.accountSecurity(ada.id)).toMatchObject({
      twoFactor: true,
      passkeys: 1,
    })
    expect(await h.auth.system.accountSecurity(randomUUID())).toBeUndefined()
  })

  it('resetSecondFactors removes TOTP, recovery codes and passkeys, and signs everything out', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const ada = await h.user('ada@acme.test')
    const ids = await seed(h, ada)
    const outcome = await h.auth.system.resetSecondFactors(ada.id)
    expect(outcome.status).toBe('ok')
    if (outcome.status !== 'ok') return
    expect(outcome.removed).toMatchObject({
      twoFactor: true,
      recoveryCodes: 2,
      passkeys: ['Laptop key'],
      personalAccessTokens: ['CI token'],
      sessions: 1,
      password: false,
    })
    const after = await h.store.findUserById(ada.id)
    expect(after?.twoFactorSecret).toBeNull()
    expect(after?.twoFactorConfirmedAt).toBeNull()
    expect(after?.passwordHash).not.toBeNull()
    expect(await h.store.countRecoveryCodes(ada.id)).toBe(0)
    expect(await h.store.findPasskeyByCredentialId(ids.credentialId)).toBeUndefined()
    expect(await h.store.findSession(ids.session)).toBeUndefined()
    expect(await h.store.findTokenByDigest(ids.token)).toBeUndefined()
    // The password still works, with no second factor asked.
    const signedIn = await h.signedIn(ada.email, '192.0.2.30')
    expect(await h.auth.state(signedIn.req)).not.toBeNull()
    // The owner is told what was removed.
    const mail = await h.mail('credentials-removed', ada.email)
    expect(mail).toMatchObject({ removed: expect.objectContaining({ twoFactor: true }) })
    expect(JSON.stringify(mail)).not.toContain('sealed-secret-placeholder')
  })

  it('resetSecondFactors refuses, writing nothing, when no way in would be left', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const bea = await h.user('bea@acme.test', { password: null })
    const ids = await seed(h, bea)
    expect(await h.auth.system.resetSecondFactors(bea.id)).toEqual({ status: 'no-way-in' })
    expect(await h.store.findPasskeyByCredentialId(ids.credentialId)).toBeDefined()
    expect(await h.store.countRecoveryCodes(bea.id)).toBe(2)
    expect(await h.store.findSession(ids.session)).toBeDefined()
    await h.auth.idle()
    expect(h.mails.filter((m) => m.kind === 'credentials-removed')).toEqual([])
  })

  it('resetSecondFactors on a passwordless account is allowed when email links are on', async () => {
    const h = harness({ store, config: { features: { ...features, emailLink: true }, passkeys } })
    const bea = await h.user('bea@acme.test', { password: null })
    await seed(h, bea)
    expect((await h.auth.system.resetSecondFactors(bea.id)).status).toBe('ok')
  })

  it('signOutEverywhere ends sessions and tokens and keeps every factor', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const ada = await h.user('ada@acme.test')
    const ids = await seed(h, ada)
    const outcome = await h.auth.system.signOutEverywhere(ada.id)
    expect(outcome.status).toBe('ok')
    if (outcome.status !== 'ok') return
    expect(outcome.removed).toMatchObject({
      sessions: 1,
      personalAccessTokens: ['CI token'],
      passkeys: [],
      twoFactor: false,
      recoveryCodes: 0,
    })
    expect(await h.store.findSession(ids.session)).toBeUndefined()
    expect(await h.store.findTokenByDigest(ids.token)).toBeUndefined()
    expect(await h.store.findPasskeyByCredentialId(ids.credentialId)).toBeDefined()
    expect(await h.store.countRecoveryCodes(ada.id)).toBe(2)
    expect((await h.store.findUserById(ada.id))?.twoFactorConfirmedAt).not.toBeNull()
  })

  it('an unknown user is not-found for both resets, and nothing is written', async () => {
    const h = harness({ store, config: { features, passkeys } })
    const ada = await h.user('ada@acme.test')
    for (const userId of ['nobody', '', randomUUID()]) {
      expect(await h.auth.system.resetSecondFactors(userId)).toEqual({ status: 'not-found' })
      expect(await h.auth.system.signOutEverywhere(userId)).toEqual({ status: 'not-found' })
    }
    const login = await h.auth.passwords.login(new Browser('192.0.2.40').req, {
      email: ada.email,
      password: PASSWORD,
    })
    expect(login.status).toBe('signed-in')
  })
})

/** The stores' id order: shorter first, then byte-wise (numeric ids sort as numbers). */
function byId(a: string, b: string): number {
  return a.length - b.length || (a < b ? -1 : a > b ? 1 : 0)
}
