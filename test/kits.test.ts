/**
 * The auth kits (RFC-0030 §1.1) as data, how a switch is planned, and that each kit's switches
 * leave exactly the right engine routes behind (a switched-off feature answers the unknown-path
 * 404, byte for byte, like every disabled feature).
 */
import { describe, expect, it } from 'vitest'
import { createAuthHandler, listAuthRoutes } from '../src/engine/http/routes.ts'
import { engineConfigFrom } from '../src/identity/engine-config.ts'
import { createNativeEngine } from '../src/identity/native.ts'
import {
  AUTH_KIT_NAMES,
  AUTH_KITS,
  type AuthKitName,
  authKit,
  DEFAULT_AUTH_KIT,
  isAuthKitName,
  KIT_FEATURE_KEYS,
  type KitFeatures,
  kitFeatures,
  kitsMatching,
  planKitSwitch,
} from '../src/kits.ts'

const APP = 'http://localhost:3000'

/** RFC-0030 §1.1, transcribed: 1 on, 0 off, '?' asked (default off), 'm' sign-in method. */
const RFC_TABLE: Readonly<Record<string, Readonly<Record<AuthKitName, string>>>> = {
  password: { api: '1', headless: 'm', basic: 'm', full: 'm' },
  emailLink: { api: '0', headless: 'm', basic: 'm', full: 'm' },
  registration: { api: '0', headless: '?', basic: '?', full: '?' },
  emailVerification: { api: '0', headless: '1', basic: '1', full: '1' },
  passwordConfirmation: { api: '1', headless: '1', basic: '1', full: '1' },
  twoFactor: { api: '0', headless: '1', basic: '0', full: '1' },
  passkeys: { api: '0', headless: '1', basic: '0', full: '1' },
  apiTokens: { api: '1', headless: '1', basic: '0', full: '1' },
  browserSessions: { api: '0', headless: '1', basic: '0', full: '1' },
  teams: { api: '0', headless: '?', basic: '0', full: '?' },
  impersonation: { api: '0', headless: '0', basic: '0', full: '0' },
  screens: { api: '0', headless: '0', basic: '1', full: '1' },
}
const CODE = { on: '1', off: '0', asked: '?', method: 'm' } as const

describe('the kit table', () => {
  it('matches RFC-0030 §1.1 for every kit and switch', () => {
    expect(Object.keys(RFC_TABLE).sort()).toEqual([...KIT_FEATURE_KEYS].sort())
    for (const kit of AUTH_KIT_NAMES)
      for (const key of KIT_FEATURE_KEYS)
        expect(CODE[AUTH_KITS[kit].switches[key]], `${kit}.${key}`).toBe(RFC_TABLE[key]?.[kit])
  })

  it('names the Laravel package each kit stands in for, and full is the default', () => {
    expect(AUTH_KIT_NAMES.map((k) => AUTH_KITS[k].laravel)).toEqual([
      'Sanctum',
      'Fortify',
      'Breeze',
      'Jetstream',
    ])
    expect(DEFAULT_AUTH_KIT).toBe('full')
    for (const kit of AUTH_KIT_NAMES) {
      expect(AUTH_KITS[kit].screens).toBe(AUTH_KITS[kit].switches.screens === 'on')
      expect(Object.isFrozen(AUTH_KITS[kit].switches)).toBe(true)
    }
  })

  it('never opens sign-up or teams unless the answers say so (review F-02)', () => {
    for (const kit of AUTH_KIT_NAMES) {
      expect(kitFeatures(kit).registration, kit).toBe(false)
      expect(kitFeatures(kit).teams, kit).toBe(false)
      expect(kitFeatures(kit).impersonation, kit).toBe(false)
    }
    expect(kitFeatures('basic', { registration: true }).registration).toBe(true)
    expect(kitFeatures('full', { teams: true }).teams).toBe(true)
    // A kit that fixes a switch ignores the answer.
    expect(kitFeatures('api', { registration: true, teams: true }).registration).toBe(false)
    expect(kitFeatures('basic', { teams: true }).teams).toBe(false)
  })

  it('takes the sign-in method for password and email links, except where the kit fixes it', () => {
    expect(kitFeatures('full', { method: 'email-link' })).toMatchObject({
      password: false,
      emailLink: true,
    })
    expect(kitFeatures('basic', { method: 'both' })).toMatchObject({
      password: true,
      emailLink: true,
    })
    expect(kitFeatures('headless')).toMatchObject({ password: true, emailLink: false })
    // api is password only, Sanctum-style.
    expect(kitFeatures('api', { method: 'email-link' })).toMatchObject({
      password: true,
      emailLink: false,
    })
  })

  it('refuses anything that is not a kit, naming the kits', () => {
    for (const bad of ['none', 'Full', '', 'jetstream', 42, undefined, null, {}]) {
      expect(isAuthKitName(bad)).toBe(false)
      expect(() => authKit(bad)).toThrow(/Choose one of: api, headless, basic, full/)
    }
    expect(() => kitFeatures('breeze' as AuthKitName)).toThrow(TypeError)
    expect(() => planKitSwitch(kitFeatures('api'), 'none' as AuthKitName)).toThrow(TypeError)
  })

  it('recognises which kits a set of switches matches', () => {
    expect(kitsMatching(kitFeatures('api'))).toEqual(['api'])
    expect(kitsMatching(kitFeatures('basic', { registration: true }))).toEqual(['basic'])
    expect(kitsMatching(kitFeatures('full', { teams: true }))).toEqual(['full'])
    expect(kitsMatching(kitFeatures('headless'))).toEqual(['headless'])
    expect(kitsMatching({ ...kitFeatures('full'), impersonation: true })).toEqual([])
  })
})

describe('planning a switch', () => {
  it('upgrade: only switches go on, and the answers carry over', () => {
    const plan = planKitSwitch(kitFeatures('basic', { registration: true }), 'full')
    expect(plan.enabled).toEqual(['twoFactor', 'passkeys', 'apiTokens', 'browserSessions'])
    expect(plan.disabled).toEqual([])
    expect(plan.features.registration).toBe(true)
  })

  it('downgrade: switches that go off are listed', () => {
    const plan = planKitSwitch(kitFeatures('full'), 'basic')
    expect(plan.disabled).toEqual(['twoFactor', 'passkeys', 'apiTokens', 'browserSessions'])
    expect(plan.enabled).toEqual([])
    const api = planKitSwitch(kitFeatures('full', { teams: true, registration: true }), 'api')
    expect(api.disabled).toEqual([
      'registration',
      'emailVerification',
      'twoFactor',
      'passkeys',
      'teams',
      'browserSessions',
      'screens',
    ])
  })

  it('is idempotent: planning the kit you are on changes nothing', () => {
    for (const kit of AUTH_KIT_NAMES) {
      const features = kitFeatures(kit, { registration: true, teams: true, method: 'both' })
      const plan = planKitSwitch(features, kit, { from: kit })
      expect(plan.enabled, kit).toEqual([])
      expect(plan.disabled, kit).toEqual([])
      expect(planKitSwitch(plan.features, kit, { from: kit }).features).toEqual(plan.features)
    }
  })

  it('keeps switches customised away from the starting kit, unless resetCustom', () => {
    const custom: KitFeatures = { ...kitFeatures('basic'), twoFactor: true, impersonation: true }
    const kept = planKitSwitch(custom, 'api', { from: 'basic' })
    expect(kept.kept).toEqual(['twoFactor', 'impersonation'])
    expect(kept.features.twoFactor).toBe(true)
    expect(kept.features.impersonation).toBe(true)
    const reset = planKitSwitch(custom, 'api', { from: 'basic', resetCustom: true })
    expect(reset.kept).toEqual([])
    expect(reset.features.twoFactor).toBe(false)
    expect(reset.disabled).toContain('impersonation')
    // Without a known starting kit nothing is customised: the target's values win.
    expect(planKitSwitch(custom, 'api').kept).toEqual([])
  })
})

/** Every route of the engine, whatever is on. */
const ROUTES = listAuthRoutes(
  createNativeEngine({ baseURL: APP, deliverPasswordReset: async () => undefined }).auth,
)

describe("each kit's routes", () => {
  it.each(AUTH_KIT_NAMES)(
    '%s: a route exists exactly when its feature is on in the kit',
    async (kit) => {
      const features = kitFeatures(kit, { registration: true, teams: true })
      const { screens: _screens, ...engineSwitches } = features
      const engine = createNativeEngine({
        baseURL: APP,
        deliverPasswordReset: async () => undefined,
        // Tenancy turns teams on whatever the kit says (teams follow tenancy), so it is on
        // here exactly when the kit has teams.
        config: engineConfigFrom({ features: engineSwitches }, { tenancy: features.teams }),
      })
      const handle = createAuthHandler(engine.auth)
      const ask = async (method: string, path: string) => {
        const res = await handle(
          new Request(`${APP}${path.replace(/:[a-z]+/g, 'x')}`, {
            method,
            headers: { 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' },
            ...(method === 'GET' || method === 'DELETE' ? {} : { body: '{}' }),
          }),
          { ip: '192.0.2.1' },
        )
        return { status: res.status, body: await res.text() }
      }
      const unknown = await ask('POST', '/no-such-route')
      expect(unknown.status).toBe(404)
      const on = (feature: string | undefined): boolean =>
        feature === undefined ||
        (feature === 'passwordReset'
          ? features.password
          : features[feature as keyof KitFeatures] === true)
      for (const route of ROUTES) {
        const got = await ask(route.method, route.path)
        if (on(route.feature))
          expect(got, `${kit}: ${route.method} ${route.path} should exist`).not.toEqual(unknown)
        else expect(got, `${kit}: ${route.method} ${route.path} should be gone`).toEqual(unknown)
      }
    },
  )
})
