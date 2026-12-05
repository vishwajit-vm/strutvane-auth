/**
 * Decision #142 (2026-12-05): common passwords are refused by default, wherever a password is set,
 * and an app turns the check off with `passwords.rejectCommon: false` in config/auth.ts. Before,
 * `createAuth()` ran no check at all unless the app passed `passwordCheck`, and no app did, so
 * `password1234` was accepted at sign-up.
 */
import { describe, expect, it } from 'vitest'
import { defineAuthConfig } from '../../src/engine/config.ts'
import { Browser, harness, rejectsWith } from './helpers/harness.ts'

const COMMON = 'password1234' // trufflehog:ignore
const UNCOMMON = 'a long and uncommon passphrase' // trufflehog:ignore

describe('the common-password check (decision #142)', () => {
  it('is on by default: the resolved config says so', () => {
    expect(defineAuthConfig({ appUrl: 'http://localhost:3000' }).passwords.rejectCommon).toBe(true)
  })

  it('refuses a common password at sign-up, in a reset and from the system API; an uncommon one passes', async () => {
    const h = harness({ config: { features: { registration: true } } })
    const error = await rejectsWith(
      () =>
        h.auth.passwords.register(new Browser().req, {
          name: 'Ada',
          email: 'ada@acme.test',
          password: COMMON,
        }),
      'weak_password',
    )
    expect(JSON.stringify(error)).toContain('compromised')
    await rejectsWith(
      () => h.auth.system.createUser({ name: 'Bob', email: 'bob@acme.test', password: COMMON }),
      'weak_password',
    )
    const user = await h.user('cy@acme.test')
    await rejectsWith(
      () => h.auth.system.setPassword({ userId: user.id, password: COMMON }),
      'weak_password',
    )
    // Spaces and case do not get a common password through.
    await rejectsWith(
      () =>
        h.auth.system.createUser({
          name: 'Dee',
          email: 'dee@acme.test',
          password: 'PASSWORD 1234',
        }),
      'weak_password',
    )
    await expect(
      h.auth.system.createUser({ name: 'Eve', email: 'eve@acme.test', password: UNCOMMON }),
    ).resolves.toMatchObject({ email: 'eve@acme.test' })
  })

  it('passwords.rejectCommon: false turns it off (the length rules still apply)', async () => {
    const h = harness({ config: { passwords: { rejectCommon: false } } })
    await expect(
      h.auth.system.createUser({ name: 'Ada', email: 'ada@acme.test', password: COMMON }),
    ).resolves.toMatchObject({ email: 'ada@acme.test' })
    await rejectsWith(
      () => h.auth.system.createUser({ name: 'Bob', email: 'bob@acme.test', password: 'short' }),
      'weak_password',
    )
  })

  it("an app's own passwordCheck replaces the built-in list", async () => {
    const h = harness({ passwordCheck: async (pw) => (pw === UNCOMMON ? 'compromised' : 'ok') })
    await expect(
      h.auth.system.createUser({ name: 'Ada', email: 'ada@acme.test', password: COMMON }),
    ).resolves.toMatchObject({ email: 'ada@acme.test' })
    await rejectsWith(
      () => h.auth.system.createUser({ name: 'Bob', email: 'bob@acme.test', password: UNCOMMON }),
      'weak_password',
    )
  })

  it('a value that is not true or false is refused at boot (a typo never reads as off)', () => {
    expect(() =>
      defineAuthConfig({
        appUrl: 'http://localhost:3000',
        passwords: { rejectCommon: 'no' as unknown as boolean },
      }),
    ).toThrow(/passwords\.rejectCommon must be true or false/)
  })
})
