/**
 * The step-up matrix: every action that adds, removes or widens a way into the account needs a
 * RECENT password confirmation (Laravel's `password.confirm`, a 3-hour window). A session cookie on
 * its own, however it was obtained, must not be enough to mint a lasting credential.
 *
 * Each row: confirm, prepare (if the action has a first step), let the window close (the session
 * stays active), then the action is refused with `password_confirmation_required` and changes
 * nothing; after a fresh confirmation the same action goes through.
 */
import { describe, expect, it } from 'vitest'
import { SoftAuthenticator } from './helpers/authenticator.ts'
import {
  type Browser,
  type Harness,
  harness,
  PASSWORD,
  rejectsWith,
  STORES,
} from './helpers/harness.ts'

const ORIGIN = 'http://localhost:3000'
const config = {
  features: { passkeys: true, twoFactor: true, apiTokens: true, impersonation: true },
  passkeys: { rpId: 'localhost', rpName: 'Acme', origins: [ORIGIN] },
}

/** Stay active (2 h idle limit) while moving past the 3 h confirmation window. */
async function pastConfirmationWindow(h: Harness, b: Browser): Promise<void> {
  for (let i = 0; i < 4; i++) {
    h.clock.advance(60 * 60_000)
    await h.auth.state(b.req)
  }
}

interface Row {
  readonly name: string
  /** Runs while confirmed (a first step, or a passkey to remove); its result goes to `act`. */
  readonly prepare?: (h: Harness, b: Browser) => Promise<unknown>
  readonly act: (h: Harness, b: Browser, prepared: unknown) => Promise<unknown>
  /** The prepared step expires with time (a WebAuthn challenge): prepare again before the retry. */
  readonly prepareAgain?: true
  /** A count that must not move when the action is refused. */
  readonly count: (h: Harness, b: Browser) => Promise<number>
}

const userId = async (h: Harness, b: Browser): Promise<string> =>
  (await h.auth.state(b.req))?.user.id ?? ''

const device = new SoftAuthenticator(ORIGIN)

const ROWS: readonly Row[] = [
  {
    name: 'create a personal access token',
    act: (h, b) => h.auth.tokens.create(b.req, { name: 'CI' }),
    count: async (h, b) => (await h.store.listTokens(await userId(h, b))).length,
  },
  {
    name: 'start registering a passkey',
    act: (h, b) => h.auth.passkeys.registrationOptions(b.req),
    count: async (h, b) => (await h.store.listPasskeys(await userId(h, b))).length,
  },
  {
    name: 'finish registering a passkey (the window closed after the options)',
    prepare: (h, b) => h.auth.passkeys.registrationOptions(b.req),
    prepareAgain: true,
    act: (h, b, options) =>
      h.auth.passkeys.register(b.req, {
        response: new SoftAuthenticator(ORIGIN).register(
          options as Parameters<SoftAuthenticator['register']>[0],
        ),
      }),
    count: async (h, b) => (await h.store.listPasskeys(await userId(h, b))).length,
  },
  {
    name: 'remove a passkey',
    prepare: async (h, b) => {
      const options = await h.auth.passkeys.registrationOptions(b.req)
      return h.auth.passkeys.register(b.req, { response: device.register(options) })
    },
    act: (h, b, added) => h.auth.passkeys.remove(b.req, { id: (added as { id: string }).id }),
    count: async (h, b) => (await h.store.listPasskeys(await userId(h, b))).length,
  },
  {
    name: 'start two-factor setup',
    act: (h, b) => h.auth.twoFactor.enable(b.req),
    count: async (h, b) =>
      (await h.store.findUserById(await userId(h, b)))?.twoFactorSecret === null ? 0 : 1,
  },
  {
    name: 'turn two-factor off',
    prepare: (h, b) => h.auth.twoFactor.enable(b.req),
    act: (h, b) => h.auth.twoFactor.disable(b.req),
    count: async (h, b) =>
      (await h.store.findUserById(await userId(h, b)))?.twoFactorSecret === null ? 0 : 1,
  },
  {
    name: 'sign out the other sessions',
    prepare: async (h) => h.signedIn('ada@acme.test', '198.51.100.9'),
    act: (h, b) => h.auth.sessions.revokeOthers(b.req),
    count: async (h, b) => (await h.store.listUserSessions(await userId(h, b))).length,
  },
  {
    name: 'start impersonating',
    act: async (h, b) => {
      const target = await h.store.findUserByEmail('vic@acme.test')
      return h.auth.impersonation.start(b.req, { userId: target?.id })
    },
    count: async (h) => {
      const target = await h.store.findUserByEmail('vic@acme.test')
      return (await h.store.listUserSessions(target?.id ?? '')).length
    },
  },
]

describe.each(STORES)('step-up: a recent password confirmation (%s store)', (store) => {
  it.each(ROWS.map((r) => [r.name, r] as const))('%s', async (_name, row) => {
    const h = harness({ store, config })
    await h.user('ada@acme.test', { roles: ['admin'] })
    await h.user('vic@acme.test', { roles: ['member'] })
    const b = await h.signedIn('ada@acme.test')
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const prepared = row.prepare ? await row.prepare(h, b) : undefined
    await pastConfirmationWindow(h, b)
    const before = await row.count(h, b)
    await rejectsWith(() => row.act(h, b, prepared), 'password_confirmation_required')
    expect(await row.count(h, b)).toBe(before)
    await h.auth.passwords.confirm(b.req, { password: PASSWORD })
    const retry = row.prepareAgain && row.prepare ? await row.prepare(h, b) : prepared
    await expect(row.act(h, b, retry)).resolves.not.toThrow()
  })
})
