/**
 * Equal work for a known and an unknown address: password-reset requests, email-link requests and
 * sign-up (with verification on) must do the SAME work before they answer, so neither the body nor
 * the response time tells whether an account exists. Everything that differs (the lookup, the
 * token or account write, which mail) runs in the background, after the response.
 *
 * Here, the deterministic check: the store and counter calls made before the answer are the same
 * sequence for both kinds of address (a proxy records them). The statistical timing check on
 * PGlite is `equal-work.perf.test.ts` (run with `npm run test:perf`, on a quiet machine: timings
 * do not belong in the deterministic gate).
 */
import { describe, expect, it } from 'vitest'
import type { CounterStore } from '../../src/engine/ports/counter-store.ts'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import { Browser, type Harness, harness, PASSWORD } from './helpers/harness.ts'

const many = { max: 100_000, windowSeconds: 60 }
const config = {
  features: { registration: true, emailVerification: true, emailLink: true },
  limits: {
    resetPerIp: many,
    resetPerAccount: many,
    emailLinkPerIp: many,
    emailLinkPerAccount: many,
    registerPerIp: many,
  },
}

type Flow = 'reset' | 'email-link' | 'register'
const FLOWS: readonly Flow[] = ['reset', 'email-link', 'register']

function act(h: Harness, flow: Flow, email: string): Promise<unknown> {
  const b = new Browser()
  if (flow === 'reset') return h.auth.passwordReset.request(b.req, { email })
  if (flow === 'email-link') return h.auth.emailLink.request(b.req, { email })
  return h.auth.passwords.register(b.req, { name: 'Someone', email, password: PASSWORD })
}

/** Record every store and counter call while `recording` is on. */
function spy(h: Harness): { calls: string[]; on(): void; off(): void } {
  const calls: string[] = []
  let recording = false
  const wrap = <T extends object>(target: T, label: string): void => {
    for (const key of Object.keys(target) as (keyof T)[]) {
      const original = target[key]
      if (typeof original !== 'function') continue
      ;(target as Record<keyof T, unknown>)[key] = (...args: unknown[]) => {
        if (recording) calls.push(`${label}.${String(key)}`)
        return (original as (...a: unknown[]) => unknown).apply(target, args)
      }
    }
  }
  wrap(h.store as AuthStore, 'store')
  wrap(h.counters as CounterStore, 'counters')
  return {
    calls,
    on: () => {
      calls.length = 0
      recording = true
    },
    off: () => {
      recording = false
    },
  }
}

describe.each(FLOWS)('equal work before the answer: %s', (flow) => {
  it('the same store and counter calls for a known and an unknown address', async () => {
    const h = harness({ store: 'memory', config })
    await h.user('known@acme.test')
    const s = spy(h)
    const sequences: string[][] = []
    for (const email of ['known@acme.test', 'nobody@acme.test']) {
      s.on()
      await act(h, flow, email)
      s.off()
      sequences.push([...s.calls])
      await h.auth.idle()
    }
    expect(sequences[0]).toEqual(sequences[1])
    // Nothing that reads or writes an account happens before the answer.
    expect(sequences[0]?.some((c) => /User|OneTime|Team|Member/.test(c))).toBe(false)
  })
})
