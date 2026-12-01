/**
 * Recovery paths and the credentials they remove: one table, credential type × recovery path.
 *
 * The rule (core/credentials.ts):
 * - a password reset and the first mailbox proof of a never-verified account (verification link in
 *   another browser, email-link sign-in) prove only that someone holds the mailbox, so EVERY other
 *   way in goes: sessions, personal access tokens, passkeys, the authenticator app (TOTP) and its
 *   recovery codes;
 * - a password change in settings (signed in, current password proven) ends other sessions and
 *   tokens but keeps passkeys and TOTP, unless `passwords.keepSecondFactorsOnChange: false`
 *   (awaiting the lead's decision on the default; the option flips it);
 * - a passkey-only account setting its FIRST password keeps its passkeys and TOTP even with the
 *   option off: it proved itself with the passkey;
 * - an operator setting the password on the server (`node strut auth:user:password`) signs every
 *   session out and revokes tokens, but keeps passkeys and TOTP (the operator knows the password).
 *
 * Credentials are seeded straight into the store after the actor's own sign-in, so every row is
 * one the path must deal with, whoever added it.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import type { AuthMail, RemovedCredentials } from '../../src/engine/ports/mailer.ts'
import type { UserRecord } from '../../src/engine/ports/store.ts'
import { parseVerificationUrl } from '../../src/engine/tokens/formats.ts'
import { Browser, type Harness, harness, PASSWORD, STORES } from './helpers/harness.ts'

const ORIGIN = 'http://localhost:3000'
const NEW_PASSWORD = 'a brand new passphrase 77'
const features = {
  registration: true,
  emailVerification: true,
  emailLink: true,
  apiTokens: true,
  passkeys: true,
  twoFactor: true,
}
const passkeys = { rpId: 'localhost', rpName: 'Acme', origins: [ORIGIN] }

type Kept = 'kept' | 'removed'
type Credential = 'other session' | 'token' | 'passkey' | 'totp'

const PATHS = [
  'password reset',
  'verification link, another browser',
  'email link, first mailbox proof',
  'settings change (default)',
  'settings change, keepSecondFactorsOnChange: false',
  'first password of a passkey-only account, option false',
  'set by an operator (auth:user:password)',
] as const
type Path = (typeof PATHS)[number]

const R: Kept = 'removed'
const K: Kept = 'kept'
/** The expectations, row by row: what each recovery path does to each credential. */
const TABLE: Readonly<Record<Path, Readonly<Record<Credential, Kept>>>> = {
  'password reset': { 'other session': R, token: R, passkey: R, totp: R },
  'verification link, another browser': { 'other session': R, token: R, passkey: R, totp: R },
  'email link, first mailbox proof': { 'other session': R, token: R, passkey: R, totp: R },
  'settings change (default)': { 'other session': R, token: R, passkey: K, totp: K },
  'settings change, keepSecondFactorsOnChange: false': {
    'other session': R,
    token: R,
    passkey: R,
    totp: R,
  },
  'first password of a passkey-only account, option false': {
    'other session': R,
    token: R,
    passkey: K,
    totp: K,
  },
  'set by an operator (auth:user:password)': { 'other session': R, token: R, passkey: K, totp: K },
}

const hex = (): string => randomBytes(32).toString('hex')

interface Seeded {
  readonly session: string
  readonly token: string
  readonly credentialId: string
}

/** Give `user` one of every credential, straight in the store. */
async function seed(h: Harness, user: UserRecord): Promise<Seeded> {
  const now = h.clock.now()
  const seeded = {
    session: hex(),
    token: hex(),
    credentialId: randomBytes(16).toString('base64url'),
  }
  await h.store.createSession({
    digest: seeded.session,
    userId: user.id,
    state: 'active',
    createdAt: now,
    lastSeenAt: now,
    expiresAt: now + 3_600_000,
    idleMs: 3_600_000,
    remember: false,
    method: 'password',
    passwordConfirmedAt: null,
    impersonatorId: null,
    ip: null,
    userAgent: null,
  })
  await h.store.addToken({
    id: randomUUID(),
    userId: user.id,
    name: 'Seeded token',
    digest: seeded.token,
    abilities: ['*'],
    createdAt: now,
    lastUsedAt: null,
    expiresAt: now + 86_400_000,
  })
  await h.store.addPasskey({
    id: randomUUID(),
    userId: user.id,
    name: 'Seeded key',
    credentialId: seeded.credentialId,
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
  return seeded
}

/** Which of the seeded credentials are still there. */
async function state(h: Harness, userId: string, s: Seeded): Promise<Record<Credential, Kept>> {
  const user = await h.store.findUserById(userId)
  const totpOn =
    user?.twoFactorConfirmedAt !== null &&
    user?.twoFactorSecret !== null &&
    (await h.store.countRecoveryCodes(userId)) > 0
  const totpGone =
    user?.twoFactorConfirmedAt === null &&
    user.twoFactorSecret === null &&
    (await h.store.countRecoveryCodes(userId)) === 0
  if (!totpOn && !totpGone) throw new Error('TOTP half removed')
  return {
    'other session': (await h.store.findSession(s.session)) ? K : R,
    token: (await h.store.findTokenByDigest(s.token)) ? K : R,
    passkey: (await h.store.findPasskeyByCredentialId(s.credentialId)) ? K : R,
    totp: totpOn ? K : R,
  }
}

/** Run one recovery path end to end; resolve the user, the seeded rows and the owner's mail. */
async function run(store: (typeof STORES)[number], path: Path) {
  const optionOff = path.includes('option false') || path.includes('keepSecondFactorsOnChange')
  const h = harness({
    store,
    config: {
      features,
      passkeys,
      ...(optionOff ? { passwords: { keepSecondFactorsOnChange: false } } : {}),
    },
  })
  const email = 'ada@acme.test'
  let mailKind: AuthMail['kind'] = 'password-changed'
  let seeded: Seeded
  let user: UserRecord
  switch (path) {
    case 'password reset': {
      user = await h.user(email)
      seeded = await seed(h, user)
      await h.auth.passwordReset.request(new Browser().req, { email })
      const token = await h.mailedToken('password-reset')
      await h.auth.passwordReset.reset(new Browser().req, { token, password: NEW_PASSWORD })
      break
    }
    case 'verification link, another browser': {
      await h.auth.passwords.register(new Browser('192.0.2.66').req, {
        name: 'Ada',
        email,
        password: PASSWORD,
      })
      await h.auth.idle() // the account is written after the answer
      const found = await h.store.findUserByEmail(email)
      if (!found) throw new Error('no user')
      user = found
      seeded = await seed(h, user)
      const mail = await h.mail('verify-email')
      const parts = 'url' in mail ? parseVerificationUrl(mail.url) : undefined
      if (!parts) throw new Error('no link')
      await h.auth.verification.verify(new Browser().req, {
        id: parts.id,
        hash: parts.hash,
        expires: String(parts.expires),
        signature: parts.signature,
      })
      mailKind = 'credentials-removed'
      break
    }
    case 'email link, first mailbox proof': {
      user = await h.user(email, { verified: false })
      seeded = await seed(h, user)
      const b = new Browser()
      await h.auth.emailLink.request(b.req, { email })
      const token = await h.mailedToken('email-link')
      await h.auth.emailLink.consume(b.req, { token })
      mailKind = 'credentials-removed'
      break
    }
    case 'settings change (default)':
    case 'settings change, keepSecondFactorsOnChange: false': {
      user = await h.user(email)
      const b = await h.signedIn(email)
      seeded = await seed(h, user)
      await h.auth.passwords.change(b.req, { current: PASSWORD, password: NEW_PASSWORD })
      expect((await h.auth.state(b.req))?.user.id).toBe(user.id) // the actor stays signed in
      break
    }
    case 'first password of a passkey-only account, option false': {
      user = await h.user(email, { password: null })
      const b = new Browser()
      await h.auth.emailLink.request(b.req, { email })
      await h.auth.emailLink.consume(b.req, { token: await h.mailedToken('email-link') })
      // The account confirmed recently (by passkey, in real life).
      const own = await h.store.listUserSessions(user.id)
      for (const s of own)
        await h.store.updateSession(s.digest, { passwordConfirmedAt: h.clock.now() })
      seeded = await seed(h, user)
      await h.auth.passwords.change(b.req, { password: NEW_PASSWORD })
      expect((await h.auth.state(b.req))?.user.id).toBe(user.id)
      break
    }
    case 'set by an operator (auth:user:password)': {
      user = await h.user(email)
      seeded = await seed(h, user)
      expect(
        (await h.auth.system.setPassword({ userId: user.id, password: NEW_PASSWORD })).status,
      ).toBe('ok')
      break
    }
  }
  await h.auth.idle()
  const mail = h.mails.filter((m) => m.kind === mailKind && m.to === email).at(-1)
  return { h, user, seeded, mail }
}

describe.each(STORES)('recovery removes credentials (%s store)', (store) => {
  it.each(PATHS)('%s', async (path) => {
    const { h, user, seeded, mail } = await run(store, path)
    const expected = TABLE[path]
    expect(await state(h, user.id, seeded)).toEqual(expected)

    // The owner is mailed the list of what went, by name (never a secret).
    expect(mail).toBeDefined()
    const removed = (mail as { readonly removed: RemovedCredentials }).removed
    expect(removed.passkeys).toEqual(expected.passkey === R ? ['Seeded key'] : [])
    expect(removed.personalAccessTokens).toEqual(['Seeded token'])
    expect(removed.twoFactor).toBe(expected.totp === R)
    expect(removed.recoveryCodes).toBe(expected.totp === R ? 2 : 0)
    expect(removed.sessions).toBeGreaterThanOrEqual(1)
    expect(JSON.stringify(mail)).not.toContain(seeded.token)

    // Audited: one event per removed passkey and token, and the 2FA switch-off.
    expect(h.eventsOf('passkey.removed')).toHaveLength(expected.passkey === R ? 1 : 0)
    expect(h.eventsOf('two-factor.disabled')).toHaveLength(expected.totp === R ? 1 : 0)
    expect(h.eventsOf('token.revoked')).toHaveLength(1)
  })
})

describe('the option is validated at boot', () => {
  it('refuses anything but a boolean', () => {
    expect(() =>
      harness({
        config: { passwords: { keepSecondFactorsOnChange: 'no' as unknown as boolean } },
      }),
    ).toThrow(/keepSecondFactorsOnChange must be true or false/)
  })
})
