/**
 * `config/auth.ts`: the typed shape of an app's auth settings, and `defineAuthConfig`.
 *
 * ```ts
 * // config/auth.ts
 * import { defineAuthConfig } from '@strutvane/auth'
 * import { env } from '../env.ts'
 *
 * export default defineAuthConfig({
 *   registration: env.AUTH_ALLOW_REGISTRATION,
 *   roles: {
 *     admin: { permissions: ['*'] },
 *     member: { permissions: ['*.viewAny', '*.view', '*.create', { action: '*.update', own: true }] },
 *     viewer: { permissions: ['*.viewAny', '*.view'] },
 *   },
 *   newModelDefaults: 'inherit-role-patterns',
 * })
 * ```
 *
 * **Why a dedicated helper instead of core's `defineConfig`?** `defineConfig` accepts any object,
 * so a misspelt key (`rolse`, `trustedOrigin`) or a wrong value shape would be silently ignored,
 * and in an authorization config "ignored" means "different access than you wrote". This helper
 * returns exactly what `defineConfig` returns (the same deep-frozen object, literal types kept for
 * typed `app.config('auth.…')` paths) but checks the object against {@link AuthConfig} and rejects
 * unknown top-level keys at compile time. The role map is validated again at boot by the provider
 * (`compileRoleMap`), for configs written without TypeScript.
 *
 * @module
 */
import { type DeepReadonly, defineConfig } from '@strutvane/framework/core'
import type { AuthConfigInput, AuthFeaturesInput, RolePreset } from './engine/config.ts'
import type { NewModelDefaults, RoleDefinition } from './policy/roles.ts'

/** Client credentials of one social sign-in provider (values usually come from the env). */
export type SocialProviderConfig = Readonly<Record<string, string | undefined>>

/**
 * Everything `config/auth.ts` may contain. The app provider (`@strutvane/auth/provider`) reads
 * `registration`, `seedAdmin`, `defaultRoles`, `session.idleMinutes`, `trustedOrigins`,
 * `trustedProxies` and the role map (`roles`, `wildcardExclude`, `newModelDefaults`); the other keys
 * are declared for the identity engines and installers that read them.
 */
export interface AuthConfig {
  /**
   * The identity engine. `native` (the default, ADR-0023) is Strutvane's own engine. `better-auth`
   * is the v1 adapter, **deprecated**: it logs a warning and will be removed in a later minor release.
   */
  readonly identity?: 'native' | 'better-auth'
  /**
   * The sign-in features (installer questions 5-12, names from CONSISTENCY #25 and #107):
   * `password`, `registration`, `emailVerification`, `passwordReset` (follows `password`),
   * `passwordConfirmation`, `twoFactor`, `passkeys`, `emailLink`, `apiTokens`, `teams`,
   * `impersonation`, `browserSessions` (on unless `false`). Everything optional is off unless set
   * here. `registration` here and the top-level `registration` both open public sign-up; either
   * one `true` is enough.
   *
   * `screens` (on unless `false`) is not an engine switch: it only tells `@strutvane/ui` (through
   * `GET {api}/auth/features`) whether to show sign-in screens; the `api` and `headless` kits turn
   * it off. `node strut auth:kit <kit>` rewrites this block (RFC-0030).
   */
  readonly features?: AuthFeaturesInput & { readonly screens?: boolean }
  /** Password length bounds (default 12–256, NIST: no composition rules). */
  readonly passwords?: AuthConfigInput['passwords']
  /** Session timeouts: idle, absolute, remember me, password confirmation, pending 2FA. */
  readonly sessions?: AuthConfigInput['sessions']
  /** How long reset, email-link, verification and invitation links live. */
  readonly links?: AuthConfigInput['links']
  /** Recovery codes, remembered devices and the authenticator issuer. */
  readonly twoFactor?: AuthConfigInput['twoFactor']
  /** Personal access tokens: allowed abilities, expiry, prefix. */
  readonly tokens?: AuthConfigInput['tokens']
  /**
   * WebAuthn relying party (`rpId`, `rpName`, `origins`). Optional: with `features.passkeys` on
   * and no block, it is `APP_URL`'s host and origin, derived at boot.
   */
  readonly passkeys?: AuthConfigInput['passkeys']
  /** Rate limits (sliding windows) for each flow. */
  readonly limits?: AuthConfigInput['limits']
  /** Lockout after repeated failures (threshold, base and maximum seconds). */
  readonly lockout?: AuthConfigInput['lockout']
  /** Team options (`personal`: give every user a personal team; default off for tenancy apps). */
  readonly teams?: AuthConfigInput['teams']
  /**
   * The starting roles when there is no role map (installer question 10):
   * `admin-member` (default) or `admin-manager-member-viewer`.
   */
  readonly rolePreset?: RolePreset
  /** Sign-in methods offered (e.g. `['email', 'google']`). */
  readonly methods?: readonly string[]
  /** The signing secret (from `AUTH_SECRET`; never hard-code it). */
  readonly secret?: string | undefined
  /**
   * Whether anyone may self-register (`POST /auth/sign-up`). Default `false`: sign-up is open only
   * when this is exactly `true`. Deny-by-default, so an app that omits the key (or loads an unset or
   * mistyped env value) never exposes public registration by accident.
   */
  readonly registration?: boolean | undefined
  readonly session?: {
    readonly driver?: string | undefined
    /** Idle timeout in minutes. */
    readonly idleMinutes?: number | undefined
  }
  /** MFA policy (`off | optional | admins | required`). */
  readonly mfa?: string | undefined
  /** Social sign-in providers by name. */
  readonly social?: Readonly<Record<string, SocialProviderConfig>>
  /**
   * The account created on boot so there is always a way in. Its role is bound to the created
   * account's id (never to the email). Default role `admin`, held globally (outside tenants).
   */
  readonly seedAdmin?: {
    readonly email?: string | undefined
    readonly password?: string | undefined
    readonly role?: string | undefined
  }
  /** Roles every self-registered user gets outside tenants. Default: none. */
  readonly defaultRoles?: readonly string[]
  /**
   * The role map (docs/07 §4.4): role → permissions, compiled into allow grants that combine with
   * the policies (`(policy allows OR role grants) AND NOT policy denies`). See `compileRoleMap`.
   */
  readonly roles?: Readonly<Record<string, RoleDefinition>>
  /** Resources no resource wildcard (`*`, `*.view`) ever matches; grant them by exact name. */
  readonly wildcardExclude?: readonly string[]
  /** What models not named in the role map get. Default `'inherit-role-patterns'`. */
  readonly newModelDefaults?: NewModelDefaults
  /**
   * Who may use a generated CRUD resource that has no `app/policies/<model>.policy.ts`. Read by
   * the framework (0.5.6+), which validates it; auth reads the framework's resource catalog only
   * when it is exactly `'role-map'` (anything else: never):
   * - `'admin-only'` (the framework's default): admins only;
   * - `'role-map'`: the roles above decide, admins always. With teams on, tenant wildcards and
   *   `{ own: true }` grants reach such a resource through the framework's resource catalog
   *   (its tenant and owner columns; the owner column is inferred: `owner_id`, else `user_id`
   *   referencing `users`). Run `node strut permissions` first to see what it opens.
   */
  readonly generatedResources?: 'admin-only' | 'role-map'
  /**
   * Extra origins allowed to call the state-changing auth endpoints (e.g. a SPA served from
   * another origin: `['https://app.example.com']`). The app URL and the request's own origin are
   * always allowed.
   *
   * This list decides sign-in, sign-up and the other calls made before a session exists. Once
   * signed in, every write carries the session cookie, and framework 0.5+ refuses a
   * cookie-carrying write whose `Origin` is not one of its own trusted CSRF origins (419
   * `csrf_token_mismatch`), before auth sees it. So list a cross-origin front end there too,
   * in `bootstrap/app.ts`: `.withMiddleware((m) => m.validateCsrfTokens({ origins: [...] }))`.
   */
  readonly trustedOrigins?: readonly string[]
  /**
   * Reverse proxies whose `X-Forwarded-For` may be trusted for rate limiting (addresses or CIDRs).
   * Default: none, so the socket peer address is used. Only list proxies you operate: a trusted
   * entry lets that peer choose the client address the per-IP limits are keyed by.
   */
  readonly trustedProxies?: readonly string[]
  readonly audit?: { readonly enabled?: boolean | undefined }
}

/** Rejects keys that {@link AuthConfig} does not declare (a typo would otherwise be ignored). */
type NoUnknownKeys<T> = { readonly [K in Exclude<keyof T, keyof AuthConfig>]: never }

/**
 * Declare `config/auth.ts`. Type-checks the object against {@link AuthConfig} (unknown top-level
 * keys are compile errors) and returns it deep-frozen, exactly like core's `defineConfig`.
 */
export function defineAuthConfig<const T extends AuthConfig>(
  config: T & NoUnknownKeys<T>,
): DeepReadonly<T> {
  return defineConfig<T>(config)
}
