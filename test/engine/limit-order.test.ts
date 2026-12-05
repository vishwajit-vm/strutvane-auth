// An attempt the client's own (per-IP) limit already refused must never count against the
// shared per-account limit. Otherwise one limited client keeps hammering and the account's limit
// trips for its real owner too: anyone could lock anyone out of password sign-in, reset or links.
// The whole class: every limiter call that pairs an IP key with an account key.
import { describe, expect, it } from 'vitest'
import { Browser, harness, PASSWORD, rejectsWith, STORES } from './helpers/harness.ts'

const ATTACKER = '198.51.100.7'
const OWNER = '203.0.113.20'
const EMAIL = 'victim@acme.test'

describe.each(STORES)('a refused attempt never charges the account limit (%s store)', (store) => {
  it('password sign-in: the owner still signs in after a limited client keeps trying', async () => {
    const h = harness({
      store,
      config: {
        limits: {
          loginPerIp: { max: 3, windowSeconds: 60 },
          loginPerAccount: { max: 5, windowSeconds: 900 },
        },
        // The lockout is a separate control (its own test below); keep it out of the way here.
        lockout: { threshold: 1000 },
      },
    })
    await h.user(EMAIL)
    const attacker = new Browser(ATTACKER)
    for (let i = 0; i < 3; i++)
      await rejectsWith(
        () => h.auth.passwords.login(attacker.req, { email: EMAIL, password: 'wrong password 1' }),
        'invalid_credentials',
      )
    // Far more refused attempts than the account allows: none of them may reach its counter.
    for (let i = 0; i < 25; i++)
      await rejectsWith(
        () => h.auth.passwords.login(attacker.req, { email: EMAIL, password: 'wrong password 1' }),
        'rate_limited',
      )
    const owner = new Browser(OWNER)
    const result = await h.auth.passwords.login(owner.req, { email: EMAIL, password: PASSWORD })
    expect(result.status).toBe('signed-in')
  })

  it('password sign-in: refused attempts never count toward the account lockout either', async () => {
    const h = harness({
      store,
      config: {
        limits: {
          loginPerIp: { max: 2, windowSeconds: 60 },
          loginPerAccount: { max: 1000, windowSeconds: 900 },
        },
        lockout: { threshold: 4 },
      },
    })
    await h.user(EMAIL)
    const attacker = new Browser(ATTACKER)
    for (let i = 0; i < 2; i++)
      await rejectsWith(
        () => h.auth.passwords.login(attacker.req, { email: EMAIL, password: 'wrong password 1' }),
        'invalid_credentials',
      )
    for (let i = 0; i < 10; i++)
      await rejectsWith(
        () => h.auth.passwords.login(attacker.req, { email: EMAIL, password: 'wrong password 1' }),
        'rate_limited',
      )
    expect(h.eventsOf('lockout')).toHaveLength(0)
    const owner = new Browser(OWNER)
    const result = await h.auth.passwords.login(owner.req, { email: EMAIL, password: PASSWORD })
    expect(result.status).toBe('signed-in')
  })

  it('password reset: the owner can still ask for a link after a limited client kept asking', async () => {
    const h = harness({
      store,
      config: {
        limits: {
          resetPerIp: { max: 2, windowSeconds: 900 },
          resetPerAccount: { max: 3, windowSeconds: 900 },
        },
      },
    })
    await h.user(EMAIL)
    const attacker = new Browser(ATTACKER)
    for (let i = 0; i < 2; i++) await h.auth.passwordReset.request(attacker.req, { email: EMAIL })
    for (let i = 0; i < 10; i++)
      await rejectsWith(
        () => h.auth.passwordReset.request(attacker.req, { email: EMAIL }),
        'rate_limited',
      )
    await h.auth.idle()
    const before = h.mails.filter((m) => m.kind === 'password-reset').length
    await h.auth.passwordReset.request(new Browser(OWNER).req, { email: EMAIL })
    await h.auth.idle()
    expect(h.mails.filter((m) => m.kind === 'password-reset')).toHaveLength(before + 1)
  })

  it('the account limit still holds against many addresses (the control is not weakened)', async () => {
    const h = harness({
      store,
      config: {
        limits: {
          loginPerIp: { max: 100, windowSeconds: 60 },
          loginPerAccount: { max: 3, windowSeconds: 900 },
        },
        lockout: { threshold: 1000 },
      },
    })
    await h.user(EMAIL)
    for (let i = 0; i < 3; i++)
      await rejectsWith(
        () =>
          h.auth.passwords.login(new Browser(`192.0.2.${i + 1}`).req, {
            email: EMAIL,
            password: 'wrong password 1',
          }),
        'invalid_credentials',
      )
    await rejectsWith(
      () =>
        h.auth.passwords.login(new Browser('192.0.2.200').req, {
          email: EMAIL,
          password: 'wrong password 1',
        }),
      'rate_limited',
    )
  })
})
