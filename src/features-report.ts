/**
 * The body of `GET {api}/auth/features` (RFC-0030 §3.3): which sign-in features this app has, so
 * `@strutvane/ui` can decide which screens to show without reading server config and without
 * edits when the kit changes (integration map mechanism 6, HTTP).
 *
 * Booleans only, the same for every caller: nothing an anonymous visitor could not learn by
 * probing the routes (each disabled route already answers the plain 404). `teams` is what is
 * served, not what is configured: team routes exist only with tenancy on. `recoveryHint` names
 * the recovery command only in local development, decided here on the server.
 *
 * @module
 */
import type { AuthFeatures } from './engine/config.ts'

/** What `GET {api}/auth/features` answers. */
export interface FeaturesReport {
  readonly screens: boolean
  readonly password: boolean
  readonly emailLink: boolean
  readonly registration: boolean
  readonly emailVerification: boolean
  readonly passwordReset: boolean
  readonly twoFactor: boolean
  readonly passkeys: boolean
  readonly apiTokens: boolean
  readonly browserSessions: boolean
  readonly teams: boolean
  readonly recoveryHint: string | null
}

/** The environments where the recovery hint is shown (never staging or production). */
const DEVELOPMENT = new Set(['local', 'development'])

/**
 * Build the report.
 *
 * @example
 * featuresReport({ features, screens: true, teamsServed: false, environment: 'production' }).recoveryHint // null
 */
export function featuresReport(input: {
  readonly features: AuthFeatures
  readonly screens: boolean
  /** Whether team routes are served (teams on AND tenancy on). */
  readonly teamsServed: boolean
  /** `APP_ENV`, lowercase; unknown counts as production. */
  readonly environment: string | undefined
}): FeaturesReport {
  const f = input.features
  return Object.freeze({
    screens: input.screens,
    password: f.password,
    emailLink: f.emailLink,
    registration: f.registration,
    emailVerification: f.emailVerification,
    passwordReset: f.passwordReset,
    twoFactor: f.twoFactor,
    passkeys: f.passkeys,
    apiTokens: f.apiTokens,
    browserSessions: f.browserSessions,
    teams: f.teams && input.teamsServed,
    recoveryHint:
      input.environment !== undefined && DEVELOPMENT.has(input.environment)
        ? 'node strut auth:recover'
        : null,
  })
}
