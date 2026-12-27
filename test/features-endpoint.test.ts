/**
 * `GET {api}/auth/features` (RFC-0030 §3.3): the public booleans `@strutvane/ui` reads to pick its
 * screens. Same body for everyone, no secrets, teams only when they are served (tenancy on), and
 * the recovery hint only in local development.
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, HooksToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, it } from 'vitest'
import { featuresReport } from '../src/features-report.ts'
import { resolveFeatures } from '../src/identity/engine-config.ts'
import { kitFeatures } from '../src/kits.ts'
import { createAuthProvider } from '../src/provider.ts'

const URL_ = 'http://localhost:3000'
const dirs: string[] = []
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

async function features(
  auth: Record<string, unknown>,
  options: { tenancy?: boolean; env?: string } = {},
) {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-features-endpoint-'))
  dirs.push(root)
  const app = createApp({
    config: {
      app: { root, url: URL_, ...(options.env ? { env: options.env } : {}) },
      api: { prefix: '/api', version: 'v1' },
      auth,
      ...(options.tenancy ? { tenancy: { enabled: true } } : {}),
    },
    providers: [createAuthProvider()],
  })
  await app.boot()
  const hooks = app.make(HooksToken)
  const out = (await hooks.run('http.onRequest', {
    request: new Request(`${URL_}/api/v1/auth/features`),
    actor: null,
    tenant: undefined,
    clientAddress: '203.0.113.9',
  })) as { response?: Response }
  const response = out.response
  if (!response) throw new Error('no answer')
  return {
    status: response.status,
    cache: response.headers.get('cache-control'),
    cookies: response.headers.getSetCookie(),
    body: (await response.json()) as Record<string, unknown>,
  }
}

describe('GET /auth/features', () => {
  it('answers every switch as a boolean, cacheable, without a cookie', async () => {
    const { screens: _s, ...switches } = kitFeatures('basic')
    const got = await features({ features: { ...switches, screens: true } })
    expect(got.status).toBe(200)
    expect(got.cache).toBe('public, max-age=60')
    expect(got.cookies).toEqual([])
    expect(got.body).toEqual({
      screens: true,
      password: true,
      emailLink: false,
      registration: false,
      emailVerification: true,
      passwordReset: true,
      twoFactor: false,
      passkeys: false,
      apiTokens: false,
      browserSessions: false,
      teams: false,
      recoveryHint: null,
    })
  })

  it('teams only when tenancy serves them', async () => {
    expect((await features({ features: { teams: true } })).body['teams']).toBe(false)
    expect((await features({}, { tenancy: true })).body['teams']).toBe(true)
  })

  it('the recovery hint only in local development', async () => {
    for (const env of ['local', 'development'])
      expect((await features({}, { env })).body['recoveryHint'], env).toBe(
        'node strut auth:recover',
      )
    // (A production app refuses to boot on the in-memory store this test uses; the report
    // itself is checked for production below.)
    expect((await features({}, { env: 'testing' })).body['recoveryHint']).toBeNull()
    expect((await features({})).body['recoveryHint']).toBeNull()
  })

  it('featuresReport: unknown environment counts as production', () => {
    const input = {
      features: { ...resolveFeatures({}, { tenancy: false }), passwordReset: true },
      screens: false,
      teamsServed: true,
      environment: undefined,
    }
    const report = featuresReport(input)
    expect(report.recoveryHint).toBeNull()
    expect(report.teams).toBe(false)
    for (const environment of ['production', 'staging', 'LOCAL'])
      expect(featuresReport({ ...input, environment }).recoveryHint, environment).toBeNull()
    expect(Object.isFrozen(report)).toBe(true)
  })
})
