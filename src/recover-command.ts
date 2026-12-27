/**
 * `node strut auth:recover`: get back into an app from the server's terminal (RFC-0030 §5).
 *
 * **Trust boundary.** It runs only as a contributed CLI command, never a route, a job or a
 * schedule. Whoever runs it can read `.env` (`APP_KEY`, the database password) and run code next
 * to the database, so they can already do anything to the app, as with Laravel's `php artisan
 * tinker`. That is why there is no sign-in, no current password and no rate limit. What the
 * command guards against is accidents and leaks:
 * - a new password never comes from argv (process listings, shell history): a hidden prompt, an
 *   environment variable's NAME (removed from the process once read) or piped stdin
 *   (password-source.ts);
 * - nothing secret is ever printed, and stored values (emails, names) are printed through
 *   {@link printable}, so a crafted name can't rewrite the terminal or disguise an account;
 * - the database and `APP_ENV` are named before anything changes, and every change needs a
 *   confirmation (a prompt, or `--yes` outside a terminal);
 * - outside a terminal, without enough flags, it refuses (exit 2) and lists the flags it needs;
 * - every change writes an audit record (recover-audit.ts).
 *
 * **No duplicated logic.** A password is set with the path of `auth:user:password`
 * (`IdentityAdmin.setPassword`), an admin is created with the path of `auth:user:create`
 * (`IdentityAdmin.createUser`), and the two credential resets go through the engine's shared
 * `removeCredentials` (recovery-admin.ts, `SystemService`).
 *
 * Order on one account: password first, then second factors, then sign-out (skipped when a
 * password or second-factor reset already signed everything out). A reset of second factors that
 * would leave the account with no way in is refused before anything changes.
 *
 * Exit codes: 0 done, 1 done but the audit record could not be written, 2 usage (or no terminal
 * to ask in), 3 refused (unknown account, weak password, no way in, entries differ), 4 the email
 * already has an account, 5 database unreachable, 130 cancelled.
 *
 * @module
 */
import { type IdentityAdmin, openIdentityAdmin } from './admin.ts'
import { IdentityAdminError } from './admin-error.ts'
import { passwordMessage } from './command-messages.ts'
import {
  type AuthCommand,
  type AuthCommandContext,
  type AuthPrompter,
  guarded,
  newPassword,
  processTerminal,
  refuse,
  str,
  usage,
} from './command-support.ts'
import type { PromptTerminal } from './hidden-prompt.ts'
import { bootAppPorts, type CommandPorts } from './identity/app-ports.ts'
import { type PasswordSource, passwordSource } from './password-source.ts'
import { printable } from './printable.ts'
import {
  appRecoveryAudit,
  type RecoveryAction,
  type RecoveryAuditWriter,
  type RecoveryChanges,
} from './recover-audit.ts'
import type { RecoveryAccount, RecoveryAdmin, RecoveryRemoved } from './recovery-admin.ts'

/** What can be swapped in tests (a fake terminal, piped input, an audit writer). */
export interface RecoverCommandOptions {
  /** The terminal for hidden password prompts. Default: the process's stdin/stderr. */
  readonly terminal?: () => PromptTerminal
  /** Reads piped input for `--password-stdin`. Default: the process's stdin. */
  readonly readStdin?: (max: number, signal: AbortSignal) => Promise<string>
  /** How long `--password-stdin` waits (default 30 s; shorter in tests). */
  readonly stdinTimeoutMs?: number
  /** Whether the process runs as root. Default: `process.getuid() === 0` (never on Windows). */
  readonly isRoot?: () => boolean
  /**
   * The app's mailer and event sink for a run that may change something. Default: boot the app
   * ({@link bootAppPorts}), so the owner is mailed and the app's listeners see the events.
   */
  readonly appPorts?: (root: string) => Promise<CommandPorts>
  /** The audit writer for a project. Default: the framework log (recover-audit.ts). */
  readonly audit?: (project: {
    readonly root: string
    readonly environment: string
  }) => RecoveryAuditWriter
}

/** What one run does to one account. */
interface RecoveryPlan {
  readonly email: string
  readonly createAdmin: boolean
  readonly name: string | undefined
  readonly resetPassword: boolean
  readonly reset2fa: boolean
  readonly signOut: boolean
  /** Why the owner is not mailed about the change (no app mailer): said after the change. */
  readonly unmailed?: string
}

type Outcome = { readonly exitCode?: number; readonly data?: unknown } | undefined

const NOTHING: RecoveryChanges = Object.freeze({
  password: false,
  sessions: 0,
  tokens: 0,
  twoFactor: false,
  passkeys: 0,
  recoveryCodes: 0,
})

/** `2026-11-02` for epoch milliseconds. */
const day = (ms: number): string => new Date(ms).toISOString().slice(0, 10)

const onOff = (on: boolean): string => (on ? 'on' : 'off')

/** The name an account gets when `--name` is left out: the part of the email before the @. */
const nameFor = (email: string): string => {
  const local = email.slice(0, email.lastIndexOf('@')).trim()
  return local === '' ? email : local.slice(0, 200)
}

/** One listed account, every stored value made safe for the terminal. */
function accountLine(account: RecoveryAccount): string {
  return passwordMessage('recover_account_line', {
    email: printable(account.email),
    name: printable(account.name),
    created: day(account.createdAt),
    password: account.password ? 'set' : 'none',
    twoFactor: onOff(account.twoFactor),
    passkeys: account.passkeys,
  })
}

/** Add what a reset removed to the run's changes. */
function plus(changes: RecoveryChanges, removed: RecoveryRemoved): RecoveryChanges {
  return {
    password: changes.password,
    sessions: changes.sessions + removed.sessions,
    tokens: changes.tokens + removed.tokens,
    twoFactor: changes.twoFactor || removed.twoFactor,
    passkeys: changes.passkeys + removed.passkeys,
    recoveryCodes: changes.recoveryCodes + removed.recoveryCodes,
  }
}

/**
 * Build `auth:recover`. A factory, like the other password commands, so tests can hand it a fake
 * terminal, piped input and an audit writer; the exported command list uses the real ones.
 *
 * @example
 * ```ts
 * const command = createRecoverCommand({ terminal: () => fakeTerminal, audit: () => async (r) => records.push(r) })
 * await command.run(ctx)
 * ```
 */
export function createRecoverCommand(options: RecoverCommandOptions = {}): AuthCommand {
  const terminal = options.terminal ?? processTerminal
  const auditFor = options.audit ?? appRecoveryAudit
  const isRoot = options.isRoot ?? (() => process.getuid?.() === 0)
  const appPortsFor = options.appPorts ?? bootAppPorts

  /** Ask before changing anything: a prompt in a terminal, `--yes` otherwise. */
  async function confirmed(
    ctx: AuthCommandContext,
    prompter: AuthPrompter | undefined,
    yes: boolean,
  ): Promise<Outcome | true> {
    if (yes) return true
    if (!prompter) return usage(ctx, passwordMessage('recover_confirm_needed'))
    if (await prompter.confirm(passwordMessage('recover_confirm'), { default: false })) return true
    ctx.out.warn(passwordMessage('recover_cancelled'))
    return { exitCode: 3 }
  }

  /** Write the audit record; a failure is reported (exit 1) after the change, never hidden. */
  async function audited(
    ctx: AuthCommandContext,
    write: RecoveryAuditWriter,
    actions: readonly RecoveryAction[],
    userId: string,
    changes: RecoveryChanges,
    error?: string,
  ): Promise<{ readonly written: boolean }> {
    try {
      await write({
        actions,
        userId,
        changes,
        ...(error === undefined ? {} : { partial: true, error }),
      })
      ctx.out.info(passwordMessage('recover_audit_written'))
      return { written: true }
    } catch (error) {
      const reason = error instanceof Error ? error.message : 'unknown error'
      ctx.out.warn(passwordMessage('recover_audit_failed', { reason: printable(reason) }))
      return { written: false }
    }
  }

  async function createAdmin(
    ctx: AuthCommandContext,
    idp: IdentityAdmin,
    recovery: RecoveryAdmin,
    plan: RecoveryPlan,
    source: Exclude<PasswordSource, { readonly kind: 'refused' }>,
    prompter: AuthPrompter | undefined,
    yes: boolean,
    write: RecoveryAuditWriter,
  ): Promise<Outcome> {
    const shown = printable(plan.email)
    // Refused before any question: an existing account is never promoted to admin.
    if (await recovery.account(plan.email))
      throw new IdentityAdminError(
        'email_unavailable',
        passwordMessage('create_taken', { email: shown }),
      )
    // A typo here hands a platform admin account to someone else's mailbox: type it twice.
    if (prompter && !yes) {
      const again = (await prompter.text(passwordMessage('recover_email_repeat'))).trim()
      if (again !== plan.email) {
        ctx.out.warn(passwordMessage('recover_email_mismatch'))
        return { exitCode: 3 }
      }
    }
    ctx.out.line(passwordMessage('recover_plan_create_admin', { email: shown }))
    const go = await confirmed(ctx, prompter, yes)
    if (go !== true) return go
    const secret = await newPassword(
      source,
      passwordMessage('recover_create_password', { email: shown }),
    )
    if (typeof secret !== 'string') return refuse(ctx, secret, 3)
    const user = await idp.createUser({
      email: plan.email,
      name: plan.name ?? nameFor(plan.email),
      password: secret,
      roles: ['admin'],
      verified: true,
    })
    ctx.out.success(
      passwordMessage('recover_created', { email: printable(user.email), id: user.id }),
    )
    const changes = { ...NOTHING, password: true }
    const audit = await audited(ctx, write, ['create-admin'], user.id, changes)
    return {
      ...(audit.written ? {} : { exitCode: 1 }),
      data: {
        actions: ['create-admin'],
        userId: user.id,
        email: printable(user.email),
        changes,
        audit: audit.written,
      },
    }
  }

  async function changeAccount(
    ctx: AuthCommandContext,
    idp: IdentityAdmin,
    recovery: RecoveryAdmin,
    plan: RecoveryPlan,
    source: Exclude<PasswordSource, { readonly kind: 'refused' }> | undefined,
    prompter: AuthPrompter | undefined,
    yes: boolean,
    write: RecoveryAuditWriter,
  ): Promise<Outcome> {
    const shown = printable(plan.email)
    const account = await recovery.account(plan.email)
    if (!account)
      throw new IdentityAdminError(
        'validation_failed',
        passwordMessage('not_found', { email: shown }),
      )
    // Never leave an account with no way in: checked before any question or change.
    const keepsWayIn =
      recovery.signIn.emailLink ||
      (recovery.signIn.password && (account.password || plan.resetPassword))
    if (plan.reset2fa && !keepsWayIn) {
      ctx.out.warn(passwordMessage('recover_no_way_in', { email: shown }))
      return { exitCode: 3 }
    }
    ctx.out.line(passwordMessage('recover_plan_heading', { email: shown }))
    if (plan.resetPassword) ctx.out.line(passwordMessage('recover_plan_password'))
    if (plan.reset2fa)
      ctx.out.line(
        passwordMessage('recover_plan_reset_2fa', {
          twoFactor: onOff(account.twoFactor),
          passkeys: account.passkeys,
        }),
      )
    if (plan.signOut) ctx.out.line(passwordMessage('recover_plan_sign_out'))
    const go = await confirmed(ctx, prompter, yes)
    if (go !== true) return go

    const actions: RecoveryAction[] = []
    let changes = NOTHING
    try {
      if (plan.resetPassword && source) {
        const secret = await newPassword(
          source,
          passwordMessage('prompt_password', { email: shown }),
        )
        if (typeof secret !== 'string') return refuse(ctx, secret, 3)
        const set = await idp.setPassword({ email: plan.email, password: secret })
        actions.push('reset-password')
        changes = {
          ...changes,
          password: true,
          sessions: set.sessionsRevoked,
          tokens: set.tokensRevoked,
        }
      }
      if (plan.reset2fa) {
        changes = plus(changes, await recovery.resetSecondFactors(plan.email))
        actions.push('reset-2fa')
      }
      if (plan.signOut) {
        // A password or second-factor reset has already signed everything out.
        if (!plan.resetPassword && !plan.reset2fa)
          changes = plus(changes, await recovery.signOutEverywhere(plan.email))
        actions.push('sign-out')
      }
    } catch (error) {
      // Nothing changed yet: the usual message ("Nothing was changed.") is true.
      if (actions.length === 0) throw error
      // Something did change: say exactly what, and audit it, instead of a message that says
      // nothing changed (and instead of no record at all).
      const reason = error instanceof IdentityAdminError ? error.code : 'unexpected_error'
      ctx.out.warn(
        passwordMessage('recover_partial', { email: shown, done: actions.join(', '), reason }),
      )
      const audit = await audited(ctx, write, actions, account.id, changes, reason)
      return {
        exitCode: 1,
        data: {
          actions,
          userId: account.id,
          email: printable(account.email),
          changes,
          partial: true,
          error: reason,
          audit: audit.written,
        },
      }
    }
    ctx.out.success(
      passwordMessage('recover_done', {
        email: shown,
        password: changes.password ? 'set' : 'unchanged',
        sessions: changes.sessions,
        tokens: changes.tokens,
        twoFactor: changes.twoFactor ? 'removed' : 'unchanged',
        passkeys: changes.passkeys,
        recoveryCodes: changes.recoveryCodes,
      }),
    )
    notifyNote(ctx, recovery, plan)
    const audit = await audited(ctx, write, actions, account.id, changes)
    return {
      ...(audit.written ? {} : { exitCode: 1 }),
      data: {
        actions,
        userId: account.id,
        email: printable(account.email),
        changes,
        audit: audit.written,
      },
    }
  }

  /** Say plainly when the owner is not mailed (never imply a mail went out). */
  function notifyNote(ctx: AuthCommandContext, recovery: RecoveryAdmin, plan: RecoveryPlan): void {
    if (!recovery.notifies)
      ctx.out.info(
        passwordMessage('recover_not_notified', {
          reason: printable(plan.unmailed ?? 'no mailer is bound (AuthMailerToken)'),
        }),
      )
  }

  async function listAccounts(
    ctx: AuthCommandContext,
    recovery: RecoveryAdmin,
    team: string | undefined,
  ): Promise<readonly RecoveryAccount[]> {
    const accounts =
      team === undefined ? await recovery.listAdmins() : await recovery.listTeamOwners(team)
    const shownTeam = team === undefined ? '' : printable(team)
    ctx.out.line(
      team === undefined
        ? passwordMessage('recover_admins_heading')
        : passwordMessage('recover_owners_heading', { team: shownTeam }),
    )
    for (const account of accounts) ctx.out.line(accountLine(account))
    if (accounts.length === 0)
      ctx.out.info(
        team === undefined
          ? passwordMessage('recover_no_admins')
          : passwordMessage('recover_no_owners', { team: shownTeam }),
      )
    return accounts
  }

  return {
    name: 'auth:recover',
    description:
      'Get back into the app from the server: list admins, reset a password, create an admin, reset 2FA, sign a user out',
    details:
      "Account recovery for whoever holds the server's terminal (like php artisan tinker, but guided and audited). Without flags, in a terminal, it lists the platform admins and asks what to do. With flags: --list [--team <slug>] lists admins (or a team's owners); --email <email> with --reset-password (asked hidden), --password-env <VAR> or --password-stdin sets a new password; --reset-2fa removes two-factor, recovery codes and passkeys so the account enrolls again; --sign-out ends every session and API token; --create-admin --email <email> creates an admin (global role admin, email confirmed). Passwords are never flags. The database and APP_ENV are shown before anything changes; outside a terminal a change needs --yes. Every change writes an audit record to storage/logs/auth_audit.log and the app's log. As root it refuses unless --allow-root (files it writes would belong to root). Exit codes: 1 done but the audit record failed, 2 usage, 3 refused, 4 the email already has an account, 5 database unreachable, 130 cancelled.",
    flags: {
      list: { type: 'boolean', description: 'List the platform admins (global role admin)' },
      team: { type: 'string', description: "With --list: list this team's owners (slug or id)" },
      email: { type: 'string', description: 'The account to recover (or to create)' },
      'reset-password': {
        type: 'boolean',
        description: 'Set a new password, asked hidden in the terminal',
      },
      'password-env': {
        type: 'string',
        description: 'Name of the environment variable holding the new password',
      },
      'password-stdin': {
        type: 'boolean',
        description: 'Read the new password from the first line of piped input',
      },
      'reset-2fa': {
        type: 'boolean',
        description: 'Remove two-factor, recovery codes and passkeys (they enroll again)',
      },
      'sign-out': {
        type: 'boolean',
        description: 'End every session and revoke every API token of the account',
      },
      'create-admin': {
        type: 'boolean',
        description: 'Create a new admin account with --email (refused if it exists)',
      },
      name: { type: 'string', description: 'With --create-admin: display name' },
      yes: { type: 'boolean', description: 'Skip the confirmation (needed without a terminal)' },
      'allow-root': {
        type: 'boolean',
        description: 'Run even as root (only when the app itself runs as root)',
      },
    },
    examples: [
      'node strut auth:recover',
      'node strut auth:recover --list',
      'node strut auth:recover --email ada@example.com --reset-password',
      'node strut auth:recover --email ada@example.com --reset-2fa --sign-out --yes',
      'node strut auth:recover --create-admin --email ops@example.com --password-stdin --yes < secret.txt',
    ],
    async run(ctx) {
      const f = ctx.flags
      // As root, the audit log and SQLite journal files it creates would belong to root, and the
      // app (another user) could no longer write them: refuse unless the operator says so.
      if (isRoot()) {
        if (f['allow-root'] !== true) {
          ctx.out.warn(passwordMessage('recover_root_refused'))
          return { exitCode: 3 }
        }
        ctx.out.warn(passwordMessage('recover_root_allowed'))
      }
      const list = f['list'] === true
      const team = str(f['team'])
      const flagEmail = str(f['email'])
      const createAdminFlag = f['create-admin'] === true
      const reset2fa = f['reset-2fa'] === true
      const signOut = f['sign-out'] === true
      const envName = str(f['password-env'])
      const stdin = f['password-stdin'] === true
      const resetPassword = f['reset-password'] === true || envName !== undefined || stdin
      const yes = f['yes'] === true
      const prompter =
        ctx.prompt?.interactive === true && ctx.globals?.interactive !== false
          ? ctx.prompt
          : undefined
      const changing = createAdminFlag || reset2fa || signOut || resetPassword

      if ((list || team !== undefined) && (changing || flagEmail !== undefined))
        return usage(ctx, passwordMessage('recover_usage'))
      if (createAdminFlag && flagEmail === undefined)
        return usage(ctx, passwordMessage('recover_email_required'))
      if (createAdminFlag && (reset2fa || signOut))
        return usage(ctx, passwordMessage('recover_usage'))
      if (flagEmail !== undefined && !changing)
        return usage(ctx, passwordMessage('recover_nothing_to_do', { email: printable(flagEmail) }))
      const guided = !list && team === undefined && !changing
      if (guided && !prompter) return usage(ctx, passwordMessage('recover_usage'))

      // The password source is decided before the database is opened: a missing one fails at once.
      let source: Exclude<PasswordSource, { readonly kind: 'refused' }> | undefined
      if (createAdminFlag || resetPassword) {
        const decided = await passwordSource({
          envName,
          stdin,
          interactive: ctx.globals?.interactive !== false,
          terminal,
          forgetEnv: true,
          ...(options.readStdin ? { readStdin: options.readStdin } : {}),
          ...(options.stdinTimeoutMs !== undefined
            ? { stdinTimeoutMs: options.stdinTimeoutMs }
            : {}),
        })
        if (decided.kind === 'refused') return refuse(ctx, decided, 2)
        source = decided
      }

      return guarded(ctx, async () => {
        const root = ctx.requireProject().root
        // Listing changes nothing: only a run that may change something boots the app.
        const app = list || team !== undefined ? undefined : await appPortsFor(root)
        const ports = app?.ports
        let idp: IdentityAdmin
        try {
          idp = await openIdentityAdmin({
            root,
            ...(ports?.mails ? { mailer: ports.mailer } : {}),
            ...(ports ? { events: ports.events } : {}),
          })
        } catch (error) {
          await app?.close()
          throw error
        }
        try {
          const recovery = await idp.recovery()
          ctx.out.info(
            passwordMessage('recover_target', {
              target: printable(recovery.target),
              environment: printable(recovery.environment),
            }),
          )
          const write = auditFor({ root, environment: recovery.environment })

          if (list || team !== undefined) {
            const accounts = await listAccounts(ctx, recovery, team)
            // JSON escapes C0 controls only: stored values go through the same sanitiser.
            const shown = accounts.map((a) => ({
              ...a,
              email: printable(a.email),
              name: printable(a.name),
            }))
            return { data: { team: team === undefined ? null : printable(team), accounts: shown } }
          }

          let plan: RecoveryPlan
          if (guided && prompter) {
            const chosen = await guidedPlan(ctx, recovery, prompter)
            if (chosen === undefined) return { exitCode: 3 }
            plan = chosen
            if (plan.createAdmin || plan.resetPassword) {
              const decided = await passwordSource({ interactive: true, terminal })
              if (decided.kind === 'refused') return refuse(ctx, decided, 2)
              source = decided
            }
          } else {
            plan = {
              email: flagEmail ?? '',
              createAdmin: createAdminFlag,
              name: str(f['name']),
              resetPassword,
              reset2fa,
              signOut,
            }
          }
          if (plan.createAdmin && source)
            return await createAdmin(ctx, idp, recovery, plan, source, prompter, yes, write)
          const told = app?.reason === undefined ? plan : { ...plan, unmailed: app.reason }
          return await changeAccount(ctx, idp, recovery, told, source, prompter, yes, write)
        } finally {
          // The engine's mail first (it may use the app's mailer), then the app.
          await idp.close()
          await app?.close()
        }
      })
    },
  }

  /**
   * The guided flow: show the admins, ask what to do and for which account. A reset of second
   * factors on an account that would be left with no way in also sets a password (the plan says
   * so before the confirmation).
   */
  async function guidedPlan(
    ctx: AuthCommandContext,
    recovery: RecoveryAdmin,
    prompter: AuthPrompter,
  ): Promise<RecoveryPlan | undefined> {
    let admins: readonly RecoveryAccount[] = []
    try {
      admins = await listAccounts(ctx, recovery, undefined)
    } catch (error) {
      // A store that can't list by role: say so, and let the operator name the account.
      if (!(error instanceof Error) || error.name !== 'IdentitySetupError') throw error
      ctx.out.info(error.message)
    }
    const action = await prompter.select(passwordMessage('recover_choose'), [
      { value: 'reset-password', label: passwordMessage('recover_action_password') },
      { value: 'create-admin', label: passwordMessage('recover_action_create_admin') },
      { value: 'reset-2fa', label: passwordMessage('recover_action_reset_2fa') },
      { value: 'sign-out', label: passwordMessage('recover_action_sign_out') },
    ])
    const first = admins[0]
    const email = (
      await prompter.text(
        passwordMessage('recover_email_prompt'),
        action !== 'create-admin' && first ? { default: printable(first.email) } : {},
      )
    ).trim()
    if (email === '') {
      ctx.out.warn(passwordMessage('recover_cancelled'))
      return undefined
    }
    const reset2fa = action === 'reset-2fa'
    let resetPassword = action === 'reset-password'
    if (reset2fa && !recovery.signIn.emailLink) {
      const account = await recovery.account(email)
      if (account && !account.password) resetPassword = recovery.signIn.password
    }
    return {
      email,
      createAdmin: action === 'create-admin',
      name: undefined,
      resetPassword,
      reset2fa,
      signOut: action === 'sign-out',
    }
  }
}
