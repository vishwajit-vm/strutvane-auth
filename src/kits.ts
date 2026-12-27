/**
 * `@strutvane/auth/kits`: the auth kits (RFC-0030 §1), as data.
 *
 * A kit is a **preset of auth's feature switches** plus whether ui should show sign-in screens.
 * It is nothing else: there is one engine and one set of screens, and auth never reads a kit name
 * to make a security decision (it reads the switches, exactly as before kits existed). So a kit
 * is a table row here, never a code path, and the installer, `node strut auth:kit` and
 * `install:auth --kit` all read the same rows.
 *
 * | Kit | Laravel | What you get |
 * |---|---|---|
 * | `api` | Sanctum | API tokens and SPA cookie sessions, no screens |
 * | `headless` | Fortify | every backend route of `full`, no screens |
 * | `basic` | Breeze | sign-in, password reset, email verification, optional sign-up |
 * | `full` (default) | Jetstream | `basic` plus two-factor, passkeys, API tokens, browser sessions, optional teams |
 *
 * `none` (no auth at all) is not a kit here: it means auth is not installed, which the installer
 * decides.
 *
 * Each switch of a kit is one of:
 * - `on` / `off`: fixed by the kit;
 * - `asked`: the installer asks (sign-up, teams), and the default answer is **off** (review F-02:
 *   B2B apps are invite-only); `auth:kit` keeps the app's current answer;
 * - `method`: from the sign-in method question (password, email link, or both), for `password`
 *   and `emailLink`; `auth:kit` keeps the app's current method.
 *
 * @example
 * ```ts
 * import { AUTH_KITS, kitFeatures } from '@strutvane/auth/kits'
 *
 * AUTH_KITS.basic.screens // true
 * kitFeatures('full', { registration: true }) // { password: true, …, registration: true, teams: false, screens: true }
 * ```
 *
 * @module
 */
import { type ExplicitFeatures, FEATURE_KEYS } from './identity/engine-config.ts'

/** The kits, in the order the installer offers them (smallest first). */
export const AUTH_KIT_NAMES: readonly ['api', 'headless', 'basic', 'full'] = Object.freeze([
  'api',
  'headless',
  'basic',
  'full',
] as const)

/** A kit name. */
export type AuthKitName = (typeof AUTH_KIT_NAMES)[number]

/** The kit the installer and `install:auth` pick when nobody chooses one (RFC-0030 §3). */
export const DEFAULT_AUTH_KIT: AuthKitName = 'full'

/**
 * The switches a kit sets: every engine feature (`passwordReset` follows `password`, so it is not
 * one) plus `screens`, which only tells `@strutvane/ui` whether to show sign-in screens (auth
 * serves no screens either way).
 */
export type KitFeature = keyof ExplicitFeatures | 'screens'

/** Every {@link KitFeature}, in a stable order (the order `config/auth.ts` lists them). */
export const KIT_FEATURE_KEYS: readonly KitFeature[] = Object.freeze([...FEATURE_KEYS, 'screens'])

/** How a kit sets one switch (see the module notes). */
export type KitSwitch = 'on' | 'off' | 'asked' | 'method'

/** All switches as booleans: what `config/auth.ts` `features` holds for a kit. */
export type KitFeatures = Readonly<Record<KitFeature, boolean>>

/** One kit. */
export interface AuthKit {
  readonly name: AuthKitName
  /** The Laravel package it stands in for, for docs and the installer's help text. */
  readonly laravel: string
  /** One line for the installer's choice list. */
  readonly summary: string
  /** Whether `@strutvane/ui` shows sign-in screens (`features.screens`). */
  readonly screens: boolean
  /** How the kit sets each switch. */
  readonly switches: Readonly<Record<KitFeature, KitSwitch>>
}

/** Builds a kit's switch table from the switches that differ from "off". */
const switches = (
  set: Partial<Record<KitFeature, KitSwitch>>,
): Readonly<Record<KitFeature, KitSwitch>> =>
  Object.freeze(
    Object.fromEntries(KIT_FEATURE_KEYS.map((key) => [key, set[key] ?? 'off'])) as Record<
      KitFeature,
      KitSwitch
    >,
  )

/**
 * The kits (RFC-0030 §1.1). `impersonation` is off in every kit: it is a Custom-only choice.
 */
export const AUTH_KITS: Readonly<Record<AuthKitName, AuthKit>> = Object.freeze({
  api: Object.freeze({
    name: 'api',
    laravel: 'Sanctum',
    summary: 'API tokens and SPA cookie sessions for your own frontend or mobile app; no screens',
    screens: false,
    // A SPA signs in with a password, Sanctum-style; no email link, no sign-up, no settings pages.
    switches: switches({ password: 'on', passwordConfirmation: 'on', apiTokens: 'on' }),
  }),
  headless: Object.freeze({
    name: 'headless',
    laravel: 'Fortify',
    summary: 'Every auth backend route of the full kit, no screens: bring your own frontend',
    screens: false,
    switches: switches({
      password: 'method',
      emailLink: 'method',
      registration: 'asked',
      emailVerification: 'on',
      passwordConfirmation: 'on',
      twoFactor: 'on',
      passkeys: 'on',
      apiTokens: 'on',
      browserSessions: 'on',
      teams: 'asked',
    }),
  }),
  basic: Object.freeze({
    name: 'basic',
    laravel: 'Breeze',
    summary: 'Sign-in, password reset, email verification and optional sign-up, with screens',
    screens: true,
    switches: switches({
      password: 'method',
      emailLink: 'method',
      registration: 'asked',
      emailVerification: 'on',
      passwordConfirmation: 'on',
      screens: 'on',
    }),
  }),
  full: Object.freeze({
    name: 'full',
    laravel: 'Jetstream',
    summary: 'Basic plus two-factor, passkeys, API tokens, browser sessions and optional teams',
    screens: true,
    switches: switches({
      password: 'method',
      emailLink: 'method',
      registration: 'asked',
      emailVerification: 'on',
      passwordConfirmation: 'on',
      twoFactor: 'on',
      passkeys: 'on',
      apiTokens: 'on',
      browserSessions: 'on',
      teams: 'asked',
      screens: 'on',
    }),
  }),
})

/** True when `value` names a kit. */
export function isAuthKitName(value: unknown): value is AuthKitName {
  return typeof value === 'string' && (AUTH_KIT_NAMES as readonly string[]).includes(value)
}

/** The sign-in method answer: how people sign in (`method` switches). */
export type SignInMethod = 'password' | 'email-link' | 'both'

/** The installer's answers for a kit's `asked` and `method` switches. Omitted: the default. */
export interface KitAnswers {
  /** Allow public sign-up (`registration`). Default `false`. */
  readonly registration?: boolean
  /** Teams (`teams`). Default `false`. */
  readonly teams?: boolean
  /** The sign-in method. Default `'password'`. */
  readonly method?: SignInMethod
}

/** The value of a `method` switch for a sign-in method. */
function methodValue(key: KitFeature, method: SignInMethod): boolean {
  if (key === 'password') return method !== 'email-link'
  return method !== 'password'
}

/**
 * The switches `config/auth.ts` holds for `kit`, with every key explicit: fixed switches as the
 * kit sets them, `asked` ones from `answers` (default off), `method` ones from `answers.method`
 * (default password). This is what the installer and `install:auth --kit` write.
 *
 * @throws {TypeError} for a name that is not a kit (a JavaScript caller can pass anything).
 * @example
 * kitFeatures('basic').registration // false
 * kitFeatures('basic', { registration: true, method: 'both' }).emailLink // true
 */
export function kitFeatures(kit: AuthKitName, answers: KitAnswers = {}): KitFeatures {
  const definition = authKit(kit)
  const method = answers.method ?? 'password'
  const entries = KIT_FEATURE_KEYS.map((key): [KitFeature, boolean] => {
    const how = definition.switches[key]
    if (how === 'on' || how === 'off') return [key, how === 'on']
    if (how === 'method') return [key, methodValue(key, method)]
    // `asked`: only the two questions the installer asks; anything else stays off.
    return [key, key === 'registration' || key === 'teams' ? answers[key] === true : false]
  })
  return Object.freeze(Object.fromEntries(entries) as Record<KitFeature, boolean>)
}

/**
 * The kit definition for a name.
 *
 * @throws {TypeError} naming the kits, for anything else.
 * @example
 * authKit('api').laravel // 'Sanctum'
 */
export function authKit(name: unknown): AuthKit {
  if (!isAuthKitName(name))
    throw new TypeError(
      `Unknown auth kit ${JSON.stringify(name)}. Choose one of: ${AUTH_KIT_NAMES.join(', ')}.`,
    )
  return AUTH_KITS[name]
}

/**
 * The kits whose fixed switches all match `features` (`asked` and `method` switches match any
 * value). Usually one kit or none; `headless` and `full` differ only in `screens`.
 *
 * @example
 * kitsMatching(kitFeatures('api')) // ['api']
 */
export function kitsMatching(features: KitFeatures): readonly AuthKitName[] {
  return AUTH_KIT_NAMES.filter((name) =>
    KIT_FEATURE_KEYS.every((key) => {
      const how = AUTH_KITS[name].switches[key]
      if (how === 'on') return features[key]
      if (how === 'off') return !features[key]
      return true
    }),
  )
}

/** What switching to a kit would change (see {@link planKitSwitch}). */
export interface KitSwitchPlan {
  readonly target: AuthKitName
  /** The switches after the switch. */
  readonly features: KitFeatures
  /** Switches that go on. */
  readonly enabled: readonly KitFeature[]
  /** Switches that go off: any one makes this a downgrade. */
  readonly disabled: readonly KitFeature[]
  /**
   * Switches the developer changed away from the kit they started from, kept as they are
   * (`resetCustom` turns them into the target kit's values instead).
   */
  readonly kept: readonly KitFeature[]
}

/** Options for {@link planKitSwitch}. */
export interface KitSwitchOptions {
  /**
   * The kit the app started from (the comment `auth:kit` writes), when known. Without it nothing
   * counts as customised, so every fixed switch takes the target kit's value.
   */
  readonly from?: AuthKitName | undefined
  /** Reset customised switches to the target kit too (`--reset-custom`). */
  readonly resetCustom?: boolean
}

/**
 * Plan a switch from the app's current switches to `target` (RFC-0030 §2):
 * - a fixed switch of the target takes the target's value, unless the developer customised it
 *   away from the kit they started from (`from`), which is kept and listed (`resetCustom`
 *   overrides);
 * - an `asked` or `method` switch keeps the app's current answer, unless the target fixes it.
 *
 * Pure: it never reads files or the database. The caller decides what a downgrade needs.
 *
 * @example
 * planKitSwitch(kitFeatures('basic'), 'full').enabled // ['twoFactor', 'passkeys', 'apiTokens', 'browserSessions']
 */
export function planKitSwitch(
  current: KitFeatures,
  target: AuthKitName,
  options: KitSwitchOptions = {},
): KitSwitchPlan {
  const to = authKit(target)
  const from = options.from === undefined ? undefined : authKit(options.from)
  const kept: KitFeature[] = []
  const entries = KIT_FEATURE_KEYS.map((key): [KitFeature, boolean] => {
    const how = to.switches[key]
    if (how === 'asked' || how === 'method') return [key, current[key]]
    const value = how === 'on'
    const before = from?.switches[key]
    const customised =
      (before === 'on' && !current[key]) || (before === 'off' && current[key] === true)
    if (customised && options.resetCustom !== true && current[key] !== value) {
      kept.push(key)
      return [key, current[key]]
    }
    return [key, value]
  })
  const features = Object.freeze(Object.fromEntries(entries) as Record<KitFeature, boolean>)
  return Object.freeze({
    target,
    features,
    enabled: Object.freeze(KIT_FEATURE_KEYS.filter((k) => !current[k] && features[k])),
    disabled: Object.freeze(KIT_FEATURE_KEYS.filter((k) => current[k] && !features[k])),
    kept: Object.freeze(kept),
  })
}
