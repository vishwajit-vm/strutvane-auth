/**
 * auth#35 and auth#36 through the services, on every store:
 * - removing a passkey never leaves an account without a way to sign in (settings and operators,
 *   with the config deciding which ways in count);
 * - a session whose stored method this version does not know still loads, shows as `'unknown'`
 *   and is never trusted more than a known one.
 */
import { describe, expect, it } from 'vitest'
import { base32Decode } from '../../src/engine/crypto/random.ts'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { totp } from '../../src/engine/totp/totp.ts'
import { passkey } from '../support/store-contract.ts'
import { SoftAuthenticator } from './helpers/authenticator.ts'
import {
  Browser,
  type Harness,
  harness,
  PASSWORD,
  rejectsWith,
  STORES,
  type StoreKind,
} from './helpers/harness.ts'

const ORIGIN = 'http://localhost:3000'
const PASSKEYS = { rpId: 'localhost', rpName: 'Acme', origins: [ORIGIN] }

async function addPasskey(h: Harness, b: Browser) {
  await h.auth.passwords.confirm(b.req, { password: PASSWORD })
  const options = await h.auth.passkeys.registrationOptions(b.req)
  return h.auth.passkeys.register(b.req, {
    response: new SoftAuthenticator(ORIGIN).register(options),
  })
}

/** A signed-in user with `count` passkeys whose password is then wiped (a passwordless account). */
async function passwordless(store: StoreKind, count: number, config: object = {}) {
  const h = harness({
    store,
    config: { features: { passkeys: true }, passkeys: PASSKEYS, ...config },
  })
  const user = await h.user()
  const b = await h.signedIn(user.email)
  const ids: string[] = []
  for (let i = 0; i < count; i++) ids.push((await addPasskey(h, b)).id)
  await h.store.updateUser(user.id, { passwordHash: null })
  return { h, b, user, ids }
}

describe.each(STORES)('auth#35: a custom store without the guarded removal (%s store)', (store) => {
  /** The store as a custom store written for 0.5.4 would be: no deletePasskeyKeepingSignIn. */
  const legacy = (s: AuthStore): AuthStore => {
    const { deletePasskeyKeepingSignIn: _dropped, ...rest } = s
    return rest
  }
  const setup = async (config: object = {}) => {
    const h = harness({
      store,
      config: { features: { passkeys: true }, passkeys: PASSKEYS, ...config },
      wrapStore: legacy,
    })
    const user = await h.user()
    await h.store.addPasskey(passkey(user.id, 'a'))
    await h.store.addPasskey(passkey(user.id, 'b'))
    return { h, user }
  }

  it('fails closed: a user removal is refused, with one warning naming the fix', async () => {
    const { h, user } = await setup()
    expect(h.store.deletePasskeyKeepingSignIn).toBeUndefined()
    // Even with a password and a second passkey: the engine cannot check atomically, so it refuses.
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'a' })).toBe(
      'last-sign-in-method',
    )
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'b' })).toBe(
      'last-sign-in-method',
    )
    expect(await h.store.listPasskeys(user.id)).toHaveLength(2)
    expect(h.logs.filter((l) => l.includes('deletePasskeyKeepingSignIn'))).toHaveLength(1)
    // Not yours stays not-found (never reveals whether it was someone's last).
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'zz' })).toBe(
      'not-found',
    )
    expect(h.eventsOf('passkey.removed')).toEqual([])
  })

  it("an operator's explicit removal still works, reported as 'ok-last' (it could not be checked)", async () => {
    const { h, user } = await setup()
    expect(
      await h.auth.system.removePasskey({
        userId: user.id,
        passkeyId: 'a',
        allowLastSignInMethod: true,
      }),
    ).toBe('ok-last')
    expect((await h.store.listPasskeys(user.id)).map((p) => p.id)).toEqual(['b'])
    expect(h.eventsOf('passkey.removed')).toHaveLength(1)
  })

  it('where the guard does not apply (email links on), removal works without a warning', async () => {
    const { h, user } = await setup({ features: { passkeys: true, emailLink: true } })
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'a' })).toBe('ok')
    expect(h.logs.filter((l) => l.includes('deletePasskeyKeepingSignIn'))).toEqual([])
  })
})

describe.each(STORES)('auth#35: keep a way to sign in (%s store)', (store) => {
  it('refuses to remove the only passkey of a passwordless account; nothing is removed or emitted', async () => {
    const { h, b, ids } = await passwordless(store, 1)
    const error = await rejectsWith(
      () => h.auth.passkeys.remove(b.req, { id: ids[0] }),
      'last_sign_in_method',
    )
    expect(error).toMatchObject({ status: 409 })
    expect(String((error as unknown as Error).message)).toMatch(/Add a password or another passkey/)
    expect(await h.auth.passkeys.list(b.req)).toHaveLength(1)
    expect(h.eventsOf('passkey.removed')).toHaveLength(0)
  })

  it('with two passkeys and no password, the first goes and the last stays', async () => {
    const { h, b, ids } = await passwordless(store, 2)
    await h.auth.passkeys.remove(b.req, { id: ids[0] })
    await rejectsWith(() => h.auth.passkeys.remove(b.req, { id: ids[1] }), 'last_sign_in_method')
    expect((await h.auth.passkeys.list(b.req)).map((p) => p.id)).toEqual([ids[1]])
    expect(h.eventsOf('passkey.removed')).toHaveLength(1)
  })

  it('with a password, the only passkey can be removed', async () => {
    const h = harness({ store, config: { features: { passkeys: true }, passkeys: PASSKEYS } })
    const user = await h.user()
    const b = await h.signedIn(user.email)
    const only = await addPasskey(h, b)
    await h.auth.passkeys.remove(b.req, { id: only.id })
    expect(await h.auth.passkeys.list(b.req)).toEqual([])
  })

  it("a not-found answer comes first: another account cannot learn whether a passkey is someone's last", async () => {
    const { h, ids } = await passwordless(store, 1)
    await h.user('eve@acme.test')
    const eve = await h.signedIn('eve@acme.test')
    await h.auth.passwords.confirm(eve.req, { password: PASSWORD })
    await rejectsWith(() => h.auth.passkeys.remove(eve.req, { id: ids[0] }), 'not_found')
    await rejectsWith(() => h.auth.passkeys.remove(eve.req, { id: 42 }), 'not_found')
  })

  it('with email links on, every account keeps that way in, so the last passkey can go', async () => {
    const { h, b, ids } = await passwordless(store, 1, {
      features: { passkeys: true, emailLink: true },
    })
    await h.auth.passkeys.remove(b.req, { id: ids[0] })
    expect(await h.auth.passkeys.list(b.req)).toEqual([])
  })

  it('operators: guarded by default, and allowed to remove the last way in only explicitly', async () => {
    const { h, user, ids } = await passwordless(store, 1)
    const passkeyId = ids[0] ?? ''
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId })).toBe(
      'last-sign-in-method',
    )
    expect(await h.store.listPasskeys(user.id)).toHaveLength(1)
    expect(
      await h.auth.system.removePasskey({
        userId: user.id,
        passkeyId,
        allowLastSignInMethod: true,
      }),
    ).toBe('ok-last')
    expect(await h.store.listPasskeys(user.id)).toEqual([])
    expect(h.eventsOf('passkey.removed')).toMatchObject([
      { userId: user.id, passkeyId, actorId: null },
    ])
    // Gone, malformed or someone else's: not found, nothing emitted.
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId })).toBe('not-found')
    expect(
      await h.auth.system.removePasskey({
        userId: 'x'.repeat(65),
        passkeyId,
        allowLastSignInMethod: true,
      }),
    ).toBe('not-found')
    expect(
      await h.auth.system.removePasskey({ userId: '', passkeyId, allowLastSignInMethod: true }),
    ).toBe('not-found')
    expect(h.eventsOf('passkey.removed')).toHaveLength(1)
  })

  it('a stored password is no way in when the app has password sign-in off', async () => {
    const h = harness({
      store,
      config: { features: { password: false, passkeys: true }, passkeys: PASSKEYS },
    })
    const user = await h.user()
    expect(user.passwordHash).not.toBeNull()
    await h.store.addPasskey(passkey(user.id, 'only'))
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'only' })).toBe(
      'last-sign-in-method',
    )
    await h.store.addPasskey(passkey(user.id, 'second'))
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'only' })).toBe('ok')
  })

  it('with passkeys off, a leftover passkey is no way in, so removing it needs no guard', async () => {
    const h = harness({ store })
    const user = await h.user()
    await h.store.updateUser(user.id, { passwordHash: null })
    await h.store.addPasskey(passkey(user.id, 'leftover'))
    expect(await h.auth.system.removePasskey({ userId: user.id, passkeyId: 'leftover' })).toBe('ok')
  })
})

describe.each(STORES)(
  'auth#36: a session method this version does not know (%s store)',
  (store) => {
    /** Rewrite the browser's session row as a newer auth would have written it. */
    async function markNewerMethod(h: Harness, userId: string, method: string): Promise<void> {
      for (const s of await h.store.listUserSessions(userId)) {
        await h.store.deleteSession(s.digest)
        await h.store.createSession({ ...s, method: method as typeof s.method })
      }
    }

    it("loads, shows as 'unknown', and is never trusted more: sensitive actions still need confirmation", async () => {
      const h = harness({ store, config: { features: { passkeys: true }, passkeys: PASSKEYS } })
      const user = await h.user()
      const b = await h.signedIn(user.email)
      await markNewerMethod(h, user.id, 'social')
      const state = await h.auth.state(b.req)
      expect(state?.user.id).toBe(user.id)
      expect(state?.session.method).toBe('unknown')
      expect((await h.auth.sessions.list(b.req)).map((s) => s.method)).toEqual(['unknown'])
      await rejectsWith(
        () => h.auth.passkeys.registrationOptions(b.req),
        'password_confirmation_required',
      )
      await h.auth.passwords.confirm(b.req, { password: PASSWORD })
      await expect(h.auth.passkeys.registrationOptions(b.req)).resolves.toBeDefined()
      // SQL stores read the stored text back and warn once; the memory store reads its own record.
      if (store !== 'memory')
        expect(h.logs.filter((l) => l.includes('does not know')).length).toBe(1)
    })

    it('a pending two-factor sign-in started by a newer version still completes, as unknown', async () => {
      const h = harness({ store, config: { features: { twoFactor: true } } })
      const user = await h.user()
      const signedIn = await h.signedIn(user.email)
      await h.auth.passwords.confirm(signedIn.req, { password: PASSWORD })
      const setup = await h.auth.twoFactor.enable(signedIn.req)
      const secret = base32Decode(setup.secret) ?? Buffer.alloc(0)
      await h.auth.twoFactor.confirm(signedIn.req, { code: totp(secret, h.clock.now()) })
      const pending = new Browser()
      await h.auth.passwords.login(pending.req, { email: user.email, password: PASSWORD })
      for (const s of await h.store.listUserSessions(user.id))
        if (s.state === 'two-factor') {
          await h.store.deleteSession(s.digest)
          await h.store.createSession({ ...s, method: 'social' as typeof s.method })
        }
      h.clock.advance(30_000)
      await h.auth.twoFactor.challenge(pending.req, { code: totp(secret, h.clock.now()) })
      expect((await h.auth.state(pending.req))?.session.method).toBe('unknown')
      expect(h.eventsOf('login').at(-1)).toMatchObject({ method: 'unknown', secondFactor: 'totp' })
      // The new session keeps the newer version's value, never the literal 'unknown'.
      const active = (await h.store.listUserSessions(user.id)).filter((s) => s.state === 'active')
      expect(active.map((s) => s.storedMethod)).toContain('social')
      expect(active.every((s) => s.storedMethod !== 'unknown')).toBe(true)
    })

    it('impersonating a user whose admin session has a newer method keeps that value too', async () => {
      const h = harness({ store, config: { features: { impersonation: true } } })
      const admin = await h.user('root@acme.test', { roles: ['admin'] })
      const member = await h.user('vic@acme.test', { roles: ['member'] })
      const browser = await h.signedIn(admin.email)
      await h.auth.passwords.confirm(browser.req, { password: PASSWORD })
      for (const s of await h.store.listUserSessions(admin.id)) {
        await h.store.deleteSession(s.digest)
        await h.store.createSession({ ...s, method: 'social' as typeof s.method })
      }
      await h.auth.impersonation.start(browser.req, { userId: member.id })
      const sessions = await h.store.listUserSessions(member.id)
      expect(sessions).toHaveLength(1)
      expect(sessions[0]).toMatchObject({ method: 'unknown', storedMethod: 'social' })
    })
  },
)
