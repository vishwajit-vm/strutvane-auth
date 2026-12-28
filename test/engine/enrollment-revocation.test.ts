/**
 * Second-factor enrollments and revocations, on every store (core/enrollment.ts).
 *
 * A reset of second factors (`auth:recover --reset-2fa`, `system.resetSecondFactors`) must leave
 * the account with NO second factor the old sessions set up: also none that was still pending (a
 * TOTP secret not yet confirmed, a passkey registration started), and none whose request was
 * already running and writes after the reset. These tests run exactly those interleavings, with a
 * store whose write is held until the revocation has finished.
 */
import { describe, expect, it } from 'vitest'
import { base32Decode } from '../../src/engine/crypto/random.ts'
import { manualClock } from '../../src/engine/ports/clock.ts'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { totp } from '../../src/engine/totp/totp.ts'
import { SoftAuthenticator } from './helpers/authenticator.ts'
import {
  Browser,
  type Harness,
  harness,
  PASSWORD,
  rejectsWith,
  START,
  STORES,
} from './helpers/harness.ts'

const ORIGIN = 'http://localhost:3000'
const config = {
  features: { passkeys: true, twoFactor: true },
  passkeys: { rpId: 'localhost', rpName: 'Acme', origins: [ORIGIN] },
}

type Held = 'updateUser' | 'replaceRecoveryCodes' | 'addPasskey'

/** A store whose `method` first runs `before` once (the revocation), then writes. */
function holding(method: Held) {
  const hold: { before: (() => Promise<unknown>) | undefined } = { before: undefined }
  const wrap = (store: AuthStore): AuthStore =>
    new Proxy(store, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver)
        if (key !== method || typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          const before = hold.before
          hold.before = undefined
          if (before) await before()
          return value.apply(target, args)
        }
      },
    })
  return { hold, wrap }
}

async function setUp(store: (typeof STORES)[number], method: Held, start = START) {
  const { hold, wrap } = holding(method)
  const h = harness({ store, config, wrapStore: wrap, clock: manualClock(start) })
  const ada = await h.user('ada@acme.test')
  const b = await h.signedIn(ada.email)
  await h.auth.passwords.confirm(b.req, { password: PASSWORD })
  return { h, hold, ada, b }
}

/** Turn TOTP on for `b`; resolves the raw secret. */
async function enableTotp(h: Harness, b: Browser): Promise<Buffer> {
  const setup = await h.auth.twoFactor.enable(b.req)
  const secret = base32Decode(setup.secret) ?? Buffer.alloc(0)
  await h.auth.twoFactor.confirm(b.req, { code: totp(secret, h.clock.now()) })
  h.clock.advance(30_000)
  return secret
}

describe.each(STORES)('enrollments overtaken by a revocation (%s store)', (store) => {
  it('a TOTP setup that writes its secret after a second-factor reset is taken back', async () => {
    const { h, hold, ada, b } = await setUp(store, 'updateUser')
    hold.before = () => h.auth.system.resetSecondFactors(ada.id)
    await rejectsWith(() => h.auth.twoFactor.enable(b.req), 'unauthenticated')
    const after = await h.store.findUserById(ada.id)
    expect(after?.twoFactorSecret).toBeNull()
    expect(after?.twoFactorConfirmedAt).toBeNull()
  })

  it('a TOTP confirmation that lands after a second-factor reset is taken back, codes included', async () => {
    const { h, hold, ada, b } = await setUp(store, 'replaceRecoveryCodes')
    const setup = await h.auth.twoFactor.enable(b.req)
    const secret = base32Decode(setup.secret) ?? Buffer.alloc(0)
    hold.before = () => h.auth.system.resetSecondFactors(ada.id)
    await rejectsWith(
      () => h.auth.twoFactor.confirm(b.req, { code: totp(secret, h.clock.now()) }),
      'unauthenticated',
    )
    const after = await h.store.findUserById(ada.id)
    expect(after?.twoFactorSecret).toBeNull()
    expect(after?.twoFactorConfirmedAt).toBeNull()
    expect(await h.store.countRecoveryCodes(ada.id)).toBe(0)
    expect(h.eventsOf('two-factor.enabled')).toHaveLength(0)
  })

  it('recovery codes regenerated after a second-factor reset are removed and never shown', async () => {
    const { h, hold, ada, b } = await setUp(store, 'replaceRecoveryCodes')
    await enableTotp(h, b)
    hold.before = () => h.auth.system.resetSecondFactors(ada.id)
    await rejectsWith(() => h.auth.twoFactor.regenerateRecoveryCodes(b.req), 'unauthenticated')
    expect(await h.store.countRecoveryCodes(ada.id)).toBe(0)
    expect(h.eventsOf('recovery-codes.regenerated')).toHaveLength(0)
  })

  it('recovery codes regenerated during a sign-out everywhere are not shown; 2FA keeps its codes', async () => {
    const { h, hold, ada, b } = await setUp(store, 'replaceRecoveryCodes')
    await enableTotp(h, b)
    hold.before = () => h.auth.system.signOutEverywhere(ada.id)
    await rejectsWith(() => h.auth.twoFactor.regenerateRecoveryCodes(b.req), 'unauthenticated')
    // 2FA stays on (a sign-out keeps factors), so the account is not left without codes.
    expect((await h.store.findUserById(ada.id))?.twoFactorConfirmedAt).not.toBeNull()
    expect(await h.store.countRecoveryCodes(ada.id)).toBeGreaterThan(0)
    expect(h.eventsOf('recovery-codes.regenerated')).toHaveLength(0)
  })

  it('a passkey registration that finishes after a second-factor reset is taken back', async () => {
    const { h, hold, ada, b } = await setUp(store, 'addPasskey')
    const options = await h.auth.passkeys.registrationOptions(b.req)
    hold.before = () => h.auth.system.resetSecondFactors(ada.id)
    const device = new SoftAuthenticator(ORIGIN)
    await rejectsWith(
      () => h.auth.passkeys.register(b.req, { response: device.register(options) }),
      'unauthenticated',
    )
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(0)
    expect(h.eventsOf('passkey.added')).toHaveLength(0)
  })

  it('a store without credentials epochs still takes the late passkey back (the session row decides)', async () => {
    const { hold, wrap } = holding('addPasskey')
    const noEpoch = (inner: AuthStore): AuthStore =>
      new Proxy(inner, {
        get: (target, key, receiver) =>
          key === 'bumpCredentialsEpoch' ? undefined : Reflect.get(target, key, receiver),
      })
    const h = harness({ store, config, wrapStore: (inner) => wrap(noEpoch(inner)) })
    const ada = await h.user('ada@acme.test')
    const b = await h.signedIn(ada.email)
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const options = await h.auth.passkeys.registrationOptions(b.req)
    hold.before = () => h.auth.system.resetSecondFactors(ada.id)
    await rejectsWith(
      () =>
        h.auth.passkeys.register(b.req, {
          response: new SoftAuthenticator(ORIGIN).register(options),
        }),
      'unauthenticated',
    )
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(0)
  })

  it('a passwordless sign-in with the passkey while it briefly existed is signed out with it', async () => {
    // addPasskey: the reset runs first; right after the passkey row is written (before the
    // enrollment's check reads the session), a parallel passwordless sign-in uses it.
    const race: {
      reset: (() => Promise<unknown>) | undefined
      signIn: (() => Promise<unknown>) | undefined
      armed: boolean
    } = { reset: undefined, signIn: undefined, armed: false }
    const wrap = (inner: AuthStore): AuthStore =>
      new Proxy(inner, {
        get(target, key, receiver) {
          const value = Reflect.get(target, key, receiver)
          if (typeof value !== 'function') return value
          if (key === 'addPasskey')
            return async (...args: unknown[]) => {
              const reset = race.reset
              race.reset = undefined
              if (reset) await reset()
              const out = await value.apply(target, args)
              race.armed = race.signIn !== undefined
              return out
            }
          if (key === 'findSession')
            return async (...args: unknown[]) => {
              const signIn = race.armed ? race.signIn : undefined
              if (signIn) {
                race.armed = false
                race.signIn = undefined
                await signIn()
              }
              return value.apply(target, args)
            }
          return value
        },
      })
    const h = harness({ store, config, wrapStore: wrap })
    const ada = await h.user('ada@acme.test')
    const b = await h.signedIn(ada.email)
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const device = new SoftAuthenticator(ORIGIN)
    const registration = device.register(await h.auth.passkeys.registrationOptions(b.req))
    const other = new Browser('192.0.2.40')
    const signInOptions = await h.auth.passkeys.authenticationOptions(other.req, {
      mode: 'passwordless',
    })
    let signedIn: unknown
    race.reset = () => h.auth.system.resetSecondFactors(ada.id)
    race.signIn = async () => {
      signedIn = await h.auth.passkeys.authenticate(other.req, {
        response: device.assert(signInOptions),
      })
    }
    await rejectsWith(
      () => h.auth.passkeys.register(b.req, { response: registration }),
      'unauthenticated',
    )
    // The parallel sign-in did get in while the passkey existed...
    expect(signedIn).toMatchObject({ status: 'signed-in' })
    // ...and is signed out again with the passkey.
    expect(await h.auth.state(other.req)).toBeNull()
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(0)
  })

  it('a team switch racing a passkey registration fails it, but signs nobody out and keeps tokens', async () => {
    const { hold, wrap } = holding('addPasskey')
    const h = harness({
      store,
      config: {
        ...config,
        features: { ...config.features, teams: true, apiTokens: true, passwordConfirmation: false },
      },
      wrapStore: wrap,
    })
    const ada = await h.user('ada@acme.test')
    const b = await h.signedIn(ada.email)
    const other = await h.signedIn(ada.email, '192.0.2.60')
    const { plainText } = await h.auth.tokens.create(b.req, { name: 'CI' })
    const personal = await h.auth.teams.current(b.req)
    const options = await h.auth.passkeys.registrationOptions(b.req)
    // The user's own second tab switches team (rotating the session) while the ceremony runs.
    hold.before = () => h.auth.teams.switch(b.req, { teamId: personal?.id })
    await rejectsWith(
      () =>
        h.auth.passkeys.register(b.req, {
          response: new SoftAuthenticator(ORIGIN).register(options),
        }),
      'unauthenticated',
    )
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(0)
    // Nothing was revoked: the rotated session, the other device and the token all still work.
    expect(await h.auth.state(b.req)).not.toBeNull()
    expect(await h.auth.state(other.req)).not.toBeNull()
    expect(await h.auth.tokens.authenticate(`Bearer ${plainText}`)).toBeDefined()
  })

  it('a stale confirmation never confirms a secret the owner started after the reset', async () => {
    // A clock with milliseconds: a store that dropped them would show here.
    const { h, hold, ada, b } = await setUp(store, 'replaceRecoveryCodes', START + 123)
    const stale = await h.auth.twoFactor.enable(b.req)
    const staleSecret = base32Decode(stale.secret) ?? Buffer.alloc(0)
    let ownerSecret: string | null = null
    hold.before = async () => {
      await h.auth.system.resetSecondFactors(ada.id)
      // The owner signs in again and starts a new setup, which they have not confirmed.
      const owner = await h.signedIn(ada.email, '192.0.2.50')
      await h.auth.passwords.confirm(owner.req, { password: PASSWORD })
      await h.auth.twoFactor.enable(owner.req)
      ownerSecret = (await h.store.findUserById(ada.id))?.twoFactorSecret ?? null
    }
    await rejectsWith(
      () => h.auth.twoFactor.confirm(b.req, { code: totp(staleSecret, h.clock.now()) }),
      'unauthenticated',
    )
    const after = await h.store.findUserById(ada.id)
    expect(ownerSecret).not.toBeNull()
    // The owner's pending secret stays, unconfirmed, with no codes nobody has seen.
    expect(after?.twoFactorSecret).toBe(ownerSecret)
    expect(after?.twoFactorConfirmedAt).toBeNull()
    expect(await h.store.countRecoveryCodes(ada.id)).toBe(0)
  })

  it('a passkey registration started before a second-factor reset cannot be finished after it', async () => {
    const h = harness({ store, config })
    const ada = await h.user('ada@acme.test')
    const b = await h.signedIn(ada.email)
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const options = await h.auth.passkeys.registrationOptions(b.req)
    await h.auth.system.resetSecondFactors(ada.id)
    // Signed in again in the same browser (its challenge cookie kept), recently confirmed.
    const again = await h.signedIn(ada.email)
    for (const [name, value] of b.jar) if (!again.jar.has(name)) again.jar.set(name, value)
    await h.auth.passwords.confirm(again.req, { password: PASSWORD })
    const device = new SoftAuthenticator(ORIGIN)
    await rejectsWith(
      () => h.auth.passkeys.register(again.req, { response: device.register(options) }),
      'invalid_token',
    )
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(0)
  })

  it('without a revocation every enrollment goes through as before', async () => {
    const { h, ada, b } = await setUp(store, 'addPasskey')
    await enableTotp(h, b)
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const options = await h.auth.passkeys.registrationOptions(b.req)
    await h.auth.passkeys.register(b.req, {
      response: new SoftAuthenticator(ORIGIN).register(options),
    })
    expect((await h.store.findUserById(ada.id))?.twoFactorConfirmedAt).not.toBeNull()
    expect(await h.store.listPasskeys(ada.id)).toHaveLength(1)
    expect((await h.auth.twoFactor.regenerateRecoveryCodes(b.req)).recoveryCodes.length).toBe(
      await h.store.countRecoveryCodes(ada.id),
    )
  })
})
