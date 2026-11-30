/**
 * The verification link: opening it (GET) only shows a page with a button; the button's POST is
 * what verifies. Mail scanners and link previews fetch every URL in a mail, so a GET that verified
 * (and, for a never-verified account, removed its credentials, #114) would act before the owner
 * ever clicked. Every GET, however often, changes nothing.
 */
import { describe, expect, it } from 'vitest'
import { createAuthHandler } from '../../src/engine/http/routes.ts'
import { Browser, harness, PASSWORD, STORES } from './helpers/harness.ts'

const APP = 'http://localhost:3000'
const config = { features: { registration: true, emailVerification: true } }

async function registered(store: (typeof STORES)[number]) {
  const h = harness({ store, config })
  await h.auth.passwords.register(new Browser().req, {
    name: 'Ada',
    email: 'ada@acme.test',
    password: PASSWORD,
  })
  const mail = await h.mail('verify-email')
  if (!('url' in mail)) throw new Error('no url')
  const url = new URL(mail.url)
  const handle = createAuthHandler(h.auth)
  const user = await h.store.findUserByEmail('ada@acme.test')
  if (!user) throw new Error('no user')
  return { h, handle, path: `${url.pathname}${url.search}`, user }
}

describe.each(STORES)('verification link page (%s store)', (store) => {
  it('GET shows a page and changes nothing, however often; POST verifies', async () => {
    const { h, handle, path, user } = await registered(store)
    for (let i = 0; i < 3; i++) {
      const res = await handle(new Request(`${APP}${path}`, { headers: { accept: 'text/html' } }), {
        ip: '192.0.2.1',
      })
      expect(res.status).toBe(200)
      expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8')
      expect(res.headers.get('content-security-policy')).toContain("default-src 'none'")
      expect(res.headers.get('referrer-policy')).toBe('no-referrer')
      expect(res.headers.get('cache-control')).toBe('no-store')
      const html = await res.text()
      expect(html).toContain('<form method="post"')
      expect(html).not.toContain('<script')
      // The form posts to the same signed URL (escaped for the attribute).
      expect(html).toContain(`action="${path.replaceAll('&', '&amp;')}"`)
    }
    expect((await h.store.findUserById(user.id))?.emailVerifiedAt).toBeNull()
    expect((await h.store.findUserById(user.id))?.passwordHash).toBe(user.passwordHash)
    expect(h.eventsOf('email.verified')).toHaveLength(0)

    const post = await handle(
      new Request(`${APP}${path}`, { method: 'POST', headers: { origin: APP } }),
      { ip: '192.0.2.1' },
    )
    expect(post.status).toBe(200)
    expect(await post.json()).toMatchObject({ status: expect.any(String) })
    expect((await h.store.findUserById(user.id))?.emailVerifiedAt).not.toBeNull()
    expect(h.eventsOf('email.verified')).toHaveLength(1)
  })

  it("the page's form post (text/html) is answered with a page; a bad link with its error status", async () => {
    const { h, handle, path } = await registered(store)
    const form = await handle(
      new Request(`${APP}${path}`, {
        method: 'POST',
        headers: {
          origin: APP,
          accept: 'text/html,application/xhtml+xml',
          'content-type': 'application/x-www-form-urlencoded',
        },
      }),
      { ip: '192.0.2.1' },
    )
    expect(form.status).toBe(200)
    expect(form.headers.get('content-type')).toBe('text/html; charset=utf-8')
    const html = await form.text()
    expect(html).toContain('Email address verified')
    // A wiped pre-verification password: the page links to choosing one (the token is the owner's).
    expect(html).toMatch(/reset-password\/[A-Za-z0-9_-]+/)
    expect(h.eventsOf('email.verified')).toHaveLength(1)

    const edited = path.replace(/signature=[0-9a-f]/, 'signature=0')
    const bad = await handle(
      new Request(`${APP}${edited === path ? path.replace('signature=', 'signature=1') : edited}`, {
        method: 'POST',
        headers: { origin: APP, accept: 'text/html' },
      }),
      { ip: '192.0.2.1' },
    )
    expect(bad.status).toBe(403)
    expect(await bad.text()).not.toContain('<script')
  })

  it('a POST from another site is refused before it reaches the link', async () => {
    const { h, handle, path, user } = await registered(store)
    const res = await handle(
      new Request(`${APP}${path}`, {
        method: 'POST',
        headers: { origin: 'https://elsewhere.example', 'sec-fetch-site': 'cross-site' },
      }),
      { ip: '192.0.2.1' },
    )
    expect(res.status).toBe(403)
    expect((await h.store.findUserById(user.id))?.emailVerifiedAt).toBeNull()
  })

  it('text in the URL never reaches the page unescaped', async () => {
    const { handle } = await registered(store)
    const res = await handle(
      new Request(`${APP}/email/verify/1/x?expires=1&signature="><img src=x onerror=alert(1)>`),
      { ip: '192.0.2.1' },
    )
    const html = await res.text()
    expect(html).not.toMatch(/<img/i)
    expect(html).not.toContain('onerror=alert(1)>')
    // Exactly one attribute-closing quote pattern per attribute: nothing broke out of `action`.
    expect(html.match(/<form [^>]*>/g)).toHaveLength(1)
  })
})
