/**
 * `auth.system.setPassword`: an operator sets a password from the server
 * (`node strut auth:user:password`, the first admin whose one-time password was never shown).
 *
 * The rules (services/system.ts): the sign-up password rules, checked before anything is read or
 * written; every session (remembered ones too), personal access token, reset/email link and
 * remembered device of the account is revoked; passkeys and TOTP stay; a password lockout is
 * lifted; `password.changed` (`via: 'system'`, no actor) is emitted and the owner mailed.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import type { UserRecord } from '../../src/engine/ports/store.ts'
import { Browser, type Harness, harness, PASSWORD, rejectsWith, STORES } from './helpers/harness.ts'

const NEW_PASSWORD = 'an operator chosen passphrase 31' // trufflehog:ignore
const hex = (): string => randomBytes(32).toString('hex')

/** A remembered session, a personal access token and a passkey, straight in the store. */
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
  return ids
}

const login = (h: Harness, email: string, password: string, ip = '192.0.2.10') =>
  h.auth.passwords.login(new Browser(ip).req, { email, password })

describe.each(STORES)('system.setPassword (%s store)', (store) => {
  it('sets the password, signs every device out (remembered too), revokes tokens, keeps passkeys', async () => {
    const h = harness({ store })
    const ada = await h.user('ada@acme.test')
    const browser = await h.signedIn(ada.email)
    const ids = await seed(h, ada)

    const outcome = await h.auth.system.setPassword({ userId: ada.id, password: NEW_PASSWORD })
    expect(outcome.status).toBe('ok')
    if (outcome.status !== 'ok') return
    expect(outcome.user.id).toBe(ada.id)
    expect(outcome.removed).toMatchObject({
      sessions: 2,
      personalAccessTokens: ['CI token'],
      passkeys: [],
      twoFactor: false,
    })

    // Every device is signed out: the browser, and the remembered session.
    expect(await h.auth.state(browser.req)).toBeNull()
    expect(await h.store.findSession(ids.session)).toBeUndefined()
    expect(await h.store.findTokenByDigest(ids.token)).toBeUndefined()
    // The second factor still stands behind the new password.
    expect(await h.store.findPasskeyByCredentialId(ids.credentialId)).toBeDefined()

    // The old password no longer works; the new one does.
    await rejectsWith(() => login(h, ada.email, PASSWORD), 'invalid_credentials')
    expect((await login(h, ada.email, NEW_PASSWORD, '192.0.2.11')).status).toBe('signed-in')

    // Audited with no actor (the system did it), and the owner is told what was removed.
    expect(h.eventsOf('password.changed')).toEqual([
      expect.objectContaining({ via: 'system', userId: ada.id, actorId: null }),
    ])
    expect(h.eventsOf('session.revoked')).toEqual([
      expect.objectContaining({ userId: ada.id, count: 2 }),
    ])
    expect(h.eventsOf('token.revoked')).toHaveLength(1)
    const mail = await h.mail('password-changed', ada.email)
    expect(mail).toMatchObject({ via: 'system', userId: ada.id })
    expect(JSON.stringify(mail)).not.toContain(NEW_PASSWORD)
    expect(JSON.stringify(h.events)).not.toContain(NEW_PASSWORD)
    expect(h.logs.join('\n')).not.toContain(NEW_PASSWORD)
  })

  it('an account without a password (passkey-only, email-link) gets one', async () => {
    const h = harness({ store })
    const bea = await h.user('bea@acme.test', { password: null })
    const outcome = await h.auth.system.setPassword({ userId: bea.id, password: NEW_PASSWORD })
    expect(outcome.status).toBe('ok')
    expect((await login(h, bea.email, NEW_PASSWORD)).status).toBe('signed-in')
  })

  it('refuses a password the sign-up rules refuse, before anything changes', async () => {
    const h = harness({
      store,
      passwordCheck: async (p) => (p === 'a breached passphrase 1' ? 'compromised' : 'ok'),
    })
    const ada = await h.user('ada@acme.test')
    const browser = await h.signedIn(ada.email)
    const cases: readonly [unknown, string, string][] = [
      ['short', 'weak_password', 'too_short'],
      ['x'.repeat(5000), 'weak_password', 'too_long'],
      ['a breached passphrase 1', 'weak_password', 'compromised'],
      [undefined, 'validation_failed', 'required'],
      [42, 'validation_failed', 'required'],
    ]
    for (const [password, code, issue] of cases) {
      const error = await rejectsWith(
        () => h.auth.system.setPassword({ userId: ada.id, password }),
        code,
      )
      expect(error).toMatchObject({
        issues: [expect.objectContaining({ field: 'password', code: issue })],
      })
    }
    // Nothing happened: still signed in, the old password works, nothing was audited or mailed.
    expect(await h.auth.state(browser.req)).not.toBeNull()
    expect((await login(h, ada.email, PASSWORD)).status).toBe('signed-in')
    expect(h.eventsOf('password.changed')).toEqual([])
    expect(h.eventsOf('session.revoked')).toEqual([])
    await h.auth.idle()
    expect(h.mails.filter((m) => m.kind === 'password-changed')).toEqual([])
  })

  it('an unknown or malformed user id is not-found, and nothing is written', async () => {
    const h = harness({ store })
    const ada = await h.user('ada@acme.test')
    for (const userId of ['nobody', '', 'x'.repeat(65), randomUUID()])
      expect(await h.auth.system.setPassword({ userId, password: NEW_PASSWORD })).toEqual({
        status: 'not-found',
      })
    expect(h.eventsOf('password.changed')).toEqual([])
    expect((await login(h, ada.email, PASSWORD)).status).toBe('signed-in')
  })

  it('lifts a password lockout, so the owner can sign in with the new password at once', async () => {
    const h = harness({ store })
    const ada = await h.user('ada@acme.test')
    for (let i = 0; i < 5; i++)
      await login(h, ada.email, 'wrong password!', `198.51.100.${i}`).catch(() => undefined)
    await rejectsWith(() => login(h, ada.email, PASSWORD, '192.0.2.77'), 'rate_limited')
    await h.auth.system.setPassword({ userId: ada.id, password: NEW_PASSWORD })
    expect((await login(h, ada.email, NEW_PASSWORD, '192.0.2.78')).status).toBe('signed-in')
  })
})
