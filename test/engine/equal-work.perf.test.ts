/**
 * Equal work, measured: password-reset requests, email-link requests and sign-up (with
 * verification on) take statistically indistinguishable time for a known and an unknown address,
 * on PGlite (a real PostgreSQL engine, so a write costs what it costs). Many interleaved timings of
 * both kinds are compared with a Mann-Whitney U test. Before the lookup and the writes moved to
 * the background, the known-address path paid for an extra write and the difference was plain.
 *
 * A timing test: it runs with `npm run test:perf` (vitest.perf.config.ts, one file at a time), not
 * in the deterministic gate. The call-sequence check is in `equal-work.test.ts`.
 */
import { PGlite } from '@electric-sql/pglite'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { pgliteClient } from '../../src/engine/store/postgres.ts'
import { computeAuthSchema } from '../support/compile-auth-schema.ts'
import { Browser, type Harness, harness, PASSWORD } from './helpers/harness.ts'

// The perf config has no global setup: build the schema from the real migrations here.
let statements: readonly string[] = []
const open: PGlite[] = []
beforeAll(async () => {
  statements = (await computeAuthSchema()).postgres
}, 180_000)
afterAll(async () => {
  for (const db of open.splice(0)) await db.close()
})

/** A harness on its own PGlite database with auth's schema. */
async function pgHarness(): Promise<Harness> {
  const db = await PGlite.create()
  open.push(db)
  for (const statement of statements) await db.query(statement)
  return harness({ store: 'postgres', pg: pgliteClient(db), config })
}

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

/** Mann-Whitney U, normal approximation with tie correction: the |z| of "a and b differ". */
function mannWhitneyZ(a: readonly number[], b: readonly number[]): number {
  const all = [...a.map((v) => ({ v, g: 0 })), ...b.map((v) => ({ v, g: 1 }))].sort(
    (x, y) => x.v - y.v,
  )
  const ranks = new Array<number>(all.length)
  let tieTerm = 0
  for (let i = 0; i < all.length; ) {
    let j = i
    while (j + 1 < all.length && all[j + 1]?.v === all[i]?.v) j++
    const rank = (i + j) / 2 + 1
    for (let k = i; k <= j; k++) ranks[k] = rank
    const t = j - i + 1
    tieTerm += t ** 3 - t
    i = j + 1
  }
  let rankSumA = 0
  all.forEach((x, i) => {
    if (x.g === 0) rankSumA += ranks[i] ?? 0
  })
  const n1 = a.length
  const n2 = b.length
  const u = rankSumA - (n1 * (n1 + 1)) / 2
  const n = n1 + n2
  const sigma = Math.sqrt(((n1 * n2) / 12) * (n + 1 - tieTerm / (n * (n - 1))))
  return Math.abs((u - (n1 * n2) / 2) / sigma)
}

describe.each(FLOWS)('equal work, timed: %s', (flow) => {
  it('statistically indistinguishable timing on PGlite (Mann-Whitney, interleaved)', async () => {
    const h = await pgHarness()
    const N = 60
    for (let i = 0; i < N; i++) await h.user(`known-${i}@acme.test`)
    // Warm up both paths (JIT, prepared statements).
    for (let i = 0; i < 5; i++) {
      await act(h, flow, `warm-known-${i}@acme.test`)
      await act(h, flow, `warm-nobody-${i}@acme.test`)
      await h.auth.idle()
    }
    const known: number[] = []
    const unknown: number[] = []
    for (let i = 0; i < N; i++) {
      // Alternate the order, so drift over the run hits both groups alike.
      const order = i % 2 === 0 ? (['known', 'nobody'] as const) : (['nobody', 'known'] as const)
      for (const kind of order) {
        const email = `${kind}-${i}@acme.test`
        const start = process.hrtime.bigint()
        await act(h, flow, email)
        const elapsed = Number(process.hrtime.bigint() - start)
        ;(kind === 'known' ? known : unknown).push(elapsed)
        await h.auth.idle()
      }
    }
    // |z| > 4.5 would be a difference at p < 1e-5; the old code (an extra write for known
    // addresses only) separated far beyond that. The bound is wide so machine noise never trips it.
    expect(mannWhitneyZ(known, unknown)).toBeLessThan(4.5)
  }, 120_000)
})
