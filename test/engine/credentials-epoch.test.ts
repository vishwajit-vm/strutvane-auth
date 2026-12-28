/**
 * The credentials epoch (auth 0.5.7), on every store.
 *
 * Revoking an account's credentials (a password change or reset, a second-factor reset, a
 * sign-out everywhere) raises `users.credentials_epoch`. Every session and personal access token
 * carries the epoch it was issued under and works only while it matches the user's. The deletes
 * alone cannot cover a request that was already running: it decided on the OLD state and writes
 * its session or token after the deletes. These tests run exactly that interleaving, through a
 * store whose write is held until the revocation has finished.
 */
import { describe, expect, it } from 'vitest'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { isMissingColumn } from '../../src/engine/store/columns.ts'
import { sqliteWithAuthSchema } from '../support/auth-schema.ts'
import { Browser, harness, PASSWORD, rejectsWith, STORES } from './helpers/harness.ts'

const NEW_PASSWORD = 'an operator chosen passphrase 57' // trufflehog:ignore
const features = { apiTokens: true, passwordConfirmation: false }

/** A store whose `createSession` / `addToken` first runs `before` once (the revocation). */
function holding(method: 'createSession' | 'addToken') {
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

describe.each(STORES)('credentials epoch (%s store)', (store) => {
  it('a sign-in that checked the old password before an operator reset is dead on arrival', async () => {
    const { hold, wrap } = holding('createSession')
    const h = harness({ store, config: { features }, wrapStore: wrap })
    const ada = await h.user('ada@acme.test')
    // The sign-in verifies the OLD password, then the reset runs before its session is written.
    hold.before = () => h.auth.system.setPassword({ userId: ada.id, password: NEW_PASSWORD })
    const late = new Browser('192.0.2.20')
    const result = await h.auth.passwords.login(late.req, { email: ada.email, password: PASSWORD })
    expect(result.status).toBe('signed-in')
    // Its session row exists, but was issued under the retired epoch.
    expect(await h.auth.state(late.req)).toBeNull()
    // The new password signs in normally.
    const fresh = new Browser('192.0.2.21')
    await h.auth.passwords.login(fresh.req, { email: ada.email, password: NEW_PASSWORD })
    expect(await h.auth.state(fresh.req)).not.toBeNull()
  })

  it('a token minted from a session that is being signed out everywhere does not work', async () => {
    const { hold, wrap } = holding('addToken')
    const h = harness({ store, config: { features }, wrapStore: wrap })
    const ada = await h.user('ada@acme.test')
    const browser = await h.signedIn(ada.email)
    hold.before = () => h.auth.system.signOutEverywhere(ada.id)
    const { plainText } = await h.auth.tokens.create(browser.req, { name: 'late' })
    // The row was written after the deletes, so it is there; the epoch makes it useless.
    expect(await h.store.listTokens(ada.id)).toHaveLength(1)
    expect(await h.auth.tokens.authenticate(`Bearer ${plainText}`)).toBeUndefined()
    expect(await h.auth.state(browser.req)).toBeNull()
  })

  it('a rotation racing a revocation does not bring the session back', async () => {
    const h = harness({ store, config: { features } })
    const ada = await h.user('ada@acme.test')
    const browser = await h.signedIn(ada.email)
    const [before] = await h.store.listUserSessions(ada.id)
    if (!before) throw new Error('no session')
    await h.auth.system.signOutEverywhere(ada.id)
    // A request still running writes its copy of the session after the deletes.
    await h.store.createSession(before)
    expect(await h.auth.state(browser.req)).toBeNull()
  })

  it("a password change keeps the user's own session (re-stamped) and nothing else", async () => {
    const h = harness({ store, config: { features } })
    const ada = await h.user('ada@acme.test')
    const own = await h.signedIn(ada.email, '192.0.2.30')
    const other = await h.signedIn(ada.email, '192.0.2.31')
    const { plainText } = await h.auth.system.createToken({ userId: ada.id, name: 'CI' })
    await h.auth.passwords.change(own.req, { current: PASSWORD, password: NEW_PASSWORD })
    expect(await h.auth.state(own.req)).not.toBeNull()
    expect(await h.auth.state(other.req)).toBeNull()
    expect(await h.auth.tokens.authenticate(`Bearer ${plainText}`)).toBeUndefined()
    expect((await h.store.findUserById(ada.id))?.credentialsEpoch).toBe(1)
    // Tokens issued after the change work (they carry the new epoch).
    const next = await h.auth.system.createToken({ userId: ada.id, name: 'CI 2' })
    expect(await h.auth.tokens.authenticate(`Bearer ${next.plainText}`)).toBeDefined()
  })

  it('bumpCredentialsEpoch counts up per user; unknown ids resolve undefined', async () => {
    const h = harness({ store })
    const ada = await h.user('ada@acme.test')
    const bea = await h.user('bea@acme.test')
    expect((await h.store.findUserById(ada.id))?.credentialsEpoch ?? 0).toBe(0)
    expect(await h.store.bumpCredentialsEpoch?.(ada.id)).toBe(1)
    expect(await h.store.bumpCredentialsEpoch?.(ada.id)).toBe(2)
    expect((await h.store.findUserById(ada.id))?.credentialsEpoch).toBe(2)
    expect((await h.store.findUserById(bea.id))?.credentialsEpoch ?? 0).toBe(0)
    for (const id of ['nobody', '', '999999'])
      expect(await h.store.bumpCredentialsEpoch?.(id)).toBeUndefined()
  })
})

describe('a database without the 0.5.7 column', () => {
  it('revokes by deleting, as before, with one warning and no epoch check', async () => {
    const db = sqliteWithAuthSchema()
    db.exec('ALTER TABLE personal_access_tokens DROP COLUMN credentials_epoch')
    db.exec('ALTER TABLE auth_sessions DROP COLUMN credentials_epoch')
    db.exec('ALTER TABLE users DROP COLUMN credentials_epoch')
    const h = harness({ store: 'sqlite', db, config: { features } })
    const ada = await h.user('ada@acme.test')
    const browser = await h.signedIn(ada.email)
    expect(await h.auth.state(browser.req)).not.toBeNull()
    expect(await h.store.bumpCredentialsEpoch?.(ada.id)).toBeUndefined()
    await h.auth.system.signOutEverywhere(ada.id)
    expect(await h.auth.state(browser.req)).toBeNull()
    const again = await h.signedIn(ada.email, '192.0.2.40')
    expect(await h.auth.state(again.req)).not.toBeNull()
    expect(h.logs.filter((l) => l.includes('credentials_epoch is missing'))).toHaveLength(1)
    await rejectsWith(
      () =>
        h.auth.passwords.login(new Browser('192.0.2.41').req, {
          email: ada.email,
          password: 'wrong password!',
        }),
      'invalid_credentials',
    )
    db.close()
  })

  it('isMissingColumn recognises each driver, only for the named column', () => {
    const pg = Object.assign(new Error('column "credentials_epoch" does not exist'), {
      code: '42703',
    })
    const mysql = Object.assign(new Error("Unknown column 'credentials_epoch' in 'field list'"), {
      errno: 1054,
    })
    const sqlite = Object.assign(new Error('no such column: credentials_epoch'), {
      code: 'ERR_SQLITE_ERROR',
    })
    for (const error of [pg, mysql, sqlite, new Error('wrapped', { cause: pg })])
      expect(isMissingColumn(error, ['credentials_epoch'])).toBe(true)
    expect(isMissingColumn(pg, ['team_id'])).toBe(false)
    expect(
      isMissingColumn(new Error('no such column: credentials_epoch'), ['credentials_epoch']),
    ).toBe(false)
  })
})
