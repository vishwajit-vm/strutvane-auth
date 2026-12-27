/**
 * `auth.kitSwitch` (RFC-0030 §2.2), the engine side of `node strut auth:kit`: counts what turning
 * features off would affect, and revokes every API token (each one audited as `token.revoked`)
 * when API tokens go off. Two-factor secrets and passkeys are never touched. On every store.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { harness, STORES } from './helpers/harness.ts'

describe.each(STORES)('auth.kitSwitch (%s store)', (store) => {
  it('impact counts and revokeAllTokens: tokens go, everything else stays', async () => {
    const h = harness({ store })
    const ada = await h.user('ada@acme.test')
    const bo = await h.user('bo@acme.test')
    const now = h.clock.now()
    for (const userId of [ada.id, ada.id, bo.id])
      await h.store.addToken({
        id: randomUUID(),
        userId,
        name: 'CI',
        digest: randomBytes(32).toString('hex'),
        abilities: ['*'],
        createdAt: now,
        lastUsedAt: null,
        expiresAt: null,
      })
    await h.store.addPasskey({
      id: randomUUID(),
      userId: bo.id,
      name: 'key',
      credentialId: randomBytes(16).toString('base64url'),
      publicKey: 'k',
      counter: 0,
      transports: [],
      backedUp: false,
      createdAt: now,
      lastUsedAt: null,
    })
    const all = { password: true, passkeys: true, emailLink: false }
    const impact = await h.auth.kitSwitch.impact({
      before: all,
      after: { ...all, passkeys: false },
    })
    expect(impact).toMatchObject({ passkeyUsers: 1, strandedUsers: 0, liveTokens: 3 })
    expect(await h.auth.kitSwitch.revokeAllTokens()).toBe(3)
    expect(h.eventsOf('token.revoked')).toHaveLength(3)
    expect(await h.auth.kitSwitch.impact({ before: all, after: all })).toMatchObject({
      liveTokens: 0,
      passkeyUsers: 1,
    })
    // Idempotent: nothing left to revoke.
    expect(await h.auth.kitSwitch.revokeAllTokens()).toBe(0)
    expect(await h.store.listPasskeys(bo.id)).toHaveLength(1)
  })
})
