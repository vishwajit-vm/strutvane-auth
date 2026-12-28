/**
 * The account-recovery side of the admin API (`node strut auth:recover`, RFC-0030 §5): who the
 * admins are, what an account holds, and the two credential resets the command adds. Password
 * changes and new admins go through {@link IdentityAdmin.setPassword} and
 * {@link IdentityAdmin.createUser}, the paths `auth:user:password` and `auth:user:create` use; this
 * module adds no second implementation of them. {@link IdentityAdmin.recovery} builds it.
 *
 * Every answer is facts and counts, never a secret. Errors are {@link IdentityAdminError}s whose
 * message says how to go on, and nothing is written when one is thrown.
 *
 * @module
 */
import { IdentityAdminError } from './admin-error.ts'
import { passwordMessage } from './command-messages.ts'
import { PLATFORM_ADMIN_ROLE, TEAM_OWNER_ROLE } from './engine/config.ts'
import type { RemovedCredentials } from './engine/ports/mailer.ts'
import type { UserRecord } from './engine/ports/store.ts'
import type { AccountSecurity, CredentialResetOutcome } from './engine/services/system.ts'
import { IdentitySetupError } from './identity/identity-setup-error.ts'
import type { NativeIdentityEngine } from './identity/native.ts'
import { printable } from './printable.ts'

/** One account as `auth:recover` shows it. */
export interface RecoveryAccount {
  readonly id: string
  readonly email: string
  readonly name: string
  /** Epoch milliseconds. */
  readonly createdAt: number
  /** Global roles, sorted. */
  readonly roles: readonly string[]
  /** A password is set. */
  readonly password: boolean
  /** A confirmed authenticator app. */
  readonly twoFactor: boolean
  /** Registered passkeys. */
  readonly passkeys: number
}

/** What a credential reset removed (counts only). */
export interface RecoveryRemoved {
  readonly userId: string
  readonly email: string
  readonly sessions: number
  readonly tokens: number
  readonly twoFactor: boolean
  readonly recoveryCodes: number
  readonly passkeys: number
}

/** The recovery operations of the admin API. Native engine only. */
export interface RecoveryAdmin {
  /** The database the changes go to, without secrets (`mysql://app@db:3306/acme (TLS: …)`). */
  readonly target: string
  /** `APP_ENV` as the app resolves it (`production` when unset). */
  readonly environment: string
  /** The ways in this app offers, for the "never leave an account with no way in" rule. */
  readonly signIn: { readonly password: boolean; readonly emailLink: boolean }
  /** Whether teams are on in this app (`--team` needs them). */
  readonly teams: boolean
  /** Whether the account owner is mailed what changed (false: the CLI engine has no mailer). */
  readonly notifies: boolean
  /**
   * The platform admins: holders of the global role `admin`, ordered by id.
   *
   * @example
   * const admins = await recovery.listAdmins()
   */
  listAdmins(): Promise<readonly RecoveryAccount[]>
  /**
   * The holders of the reserved team role `owner` in one team (slug or id). A team owner is
   * never a platform admin.
   *
   * @example
   * const owners = await recovery.listTeamOwners('acme')
   */
  listTeamOwners(team: string): Promise<readonly RecoveryAccount[]>
  /**
   * The account with this email, or `undefined`.
   *
   * @example
   * const ada = await recovery.account('ada@acme.test')
   */
  account(email: string): Promise<RecoveryAccount | undefined>
  /**
   * Remove the account's TOTP, recovery codes and passkeys, and end its sessions and tokens, so
   * it enrolls again. Refused (`no_way_in`) when the account would be left with no way in: set a
   * password first.
   *
   * @example
   * const removed = await recovery.resetSecondFactors('ada@acme.test')
   */
  resetSecondFactors(email: string): Promise<RecoveryRemoved>
  /**
   * End every session, personal access token, outstanding link and remembered device of the
   * account. Password and second factors stay.
   *
   * @example
   * const removed = await recovery.signOutEverywhere('ada@acme.test')
   */
  signOutEverywhere(email: string): Promise<RecoveryRemoved>
}

/** Where the recovery admin runs: the database it changes and the environment. */
export interface RecoveryContext {
  readonly target: string
  readonly environment: string
  /** Teams in the app (its config/auth.ts and config/tenancy.ts), not the admin engine's. */
  readonly teams: boolean
  /** The engine mails the account owner what changed (false: no mailer is wired in). */
  readonly notifies: boolean
}

const view = (security: AccountSecurity): RecoveryAccount =>
  Object.freeze({
    id: security.user.id,
    email: security.user.email,
    name: security.user.name,
    createdAt: security.user.createdAt,
    roles: security.roles,
    password: security.password,
    twoFactor: security.twoFactor,
    passkeys: security.passkeys,
  })

const counted = (user: UserRecord, removed: RemovedCredentials): RecoveryRemoved =>
  Object.freeze({
    userId: user.id,
    email: user.email,
    sessions: removed.sessions,
    tokens: removed.personalAccessTokens.length,
    twoFactor: removed.twoFactor,
    recoveryCodes: removed.recoveryCodes,
    passkeys: removed.passkeys.length,
  })

/**
 * Build the recovery admin on a native engine.
 *
 * @example
 * ```ts
 * const recovery = createRecoveryAdmin(native, { target: 'sqlite database/database.sqlite', environment: 'local' })
 * ```
 */
export function createRecoveryAdmin(
  native: NativeIdentityEngine,
  context: RecoveryContext,
): RecoveryAdmin {
  const { system, config } = native.auth

  const accounts = async (users: readonly UserRecord[]): Promise<readonly RecoveryAccount[]> => {
    const out: RecoveryAccount[] = []
    for (const user of users) {
      const security = await system.accountSecurity(user.id)
      if (security) out.push(view(security))
    }
    return Object.freeze(out)
  }

  const userByEmail = async (email: string): Promise<UserRecord> => {
    const user = await system.findUserByEmail(email)
    if (!user)
      throw new IdentityAdminError(
        'validation_failed',
        passwordMessage('not_found', { email: printable(email) }),
      )
    return user
  }

  /** A reset outcome as counts, or the refusal that explains it. */
  const settled = (email: string, outcome: CredentialResetOutcome): RecoveryRemoved => {
    if (outcome.status === 'ok') return counted(outcome.user, outcome.removed)
    if (outcome.status === 'no-way-in')
      throw new IdentityAdminError(
        'validation_failed',
        passwordMessage('recover_no_way_in', { email: printable(email) }),
      )
    // Deleted between the lookup and the write: the same answer as an unknown email.
    throw new IdentityAdminError(
      'validation_failed',
      passwordMessage('not_found', { email: printable(email) }),
    )
  }

  const admin: RecoveryAdmin = {
    target: context.target,
    environment: context.environment,
    signIn: Object.freeze({
      password: config.features.password,
      emailLink: config.features.emailLink,
    }),
    teams: context.teams,
    notifies: context.notifies,
    async listAdmins() {
      const users = await system.usersWithRole(PLATFORM_ADMIN_ROLE)
      if (users === undefined)
        throw new IdentitySetupError(passwordMessage('recover_list_unsupported'))
      return accounts(users)
    },
    async listTeamOwners(team) {
      if (!context.teams)
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('teams_off', { command: 'auth:recover --team' }),
        )
      const found = (await system.findTeamBySlug(team)) ?? (await system.findTeam(team))
      if (!found)
        throw new IdentityAdminError(
          'validation_failed',
          passwordMessage('recover_team_not_found', { team: printable(team) }),
        )
      const members = await system.listMembers(found.id)
      return accounts(members.filter((m) => m.member.role === TEAM_OWNER_ROLE).map((m) => m.user))
    },
    async account(email) {
      const user = await system.findUserByEmail(email)
      if (!user) return undefined
      const security = await system.accountSecurity(user.id)
      return security ? view(security) : undefined
    },
    async resetSecondFactors(email) {
      const user = await userByEmail(email)
      const outcome = await system.resetSecondFactors(user.id)
      // Background work (mail, when the engine has a mailer) finishes before the process ends.
      await native.auth.idle()
      return settled(email, outcome)
    },
    async signOutEverywhere(email) {
      const user = await userByEmail(email)
      const outcome = await system.signOutEverywhere(user.id)
      await native.auth.idle()
      return settled(email, outcome)
    },
  }
  return Object.freeze(admin)
}
