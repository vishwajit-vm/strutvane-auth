/**
 * The audit record of `node strut auth:recover` (RFC-0030 §5.6).
 *
 * Every change an operator makes from the server's terminal is written through the framework's
 * log pipeline (ADR-0022: the app's `config/logging.ts` channels, redaction always on), to two
 * places:
 * - the app's default channel at `warning`, where its log shipping already looks;
 * - a dedicated `storage/logs/auth_audit.log` channel that writes every level, so a `LOG_LEVEL`
 *   set to `error` can't drop the record.
 *
 * The record holds the action, the account's id, counts of what changed and who ran it on which
 * machine (`os.userInfo()`, not the environment, which anyone can set; plus `SUDO_USER`). Never an
 * email address, a secret or anything derived from a password.
 *
 * Auth opens no file itself: `storage/logs/auth_audit.log` is written by the framework's `single`
 * log driver (`manager.build({ driver: 'single' })` below), so how that file is opened (symlinks,
 * non-regular files, permissions) is the framework's rule, the same for every log file of the app.
 * The framework's shared safe-file guard (framework PR #74) covers it once released; auth then
 * only raises its framework floor (follow-up for framework 0.5.9+), and copies none of that here.
 *
 * A record that can't be written is an error the command reports AFTER the change (it is not
 * rolled back: locking someone out because a disk was full is worse), so the operator knows the
 * record is missing.
 *
 * @module
 */
import { hostname, userInfo } from 'node:os'
import { loadAppConfig } from './admin.ts'

/** One action `auth:recover` performs. */
export type RecoveryAction = 'reset-password' | 'reset-2fa' | 'sign-out' | 'create-admin'

/** What one run changed for one account (counts only). */
export interface RecoveryChanges {
  readonly password: boolean
  readonly sessions: number
  readonly tokens: number
  readonly twoFactor: boolean
  readonly passkeys: number
  readonly recoveryCodes: number
}

/** The audit record of one `auth:recover` run. */
export interface RecoveryAuditRecord {
  readonly actions: readonly RecoveryAction[]
  readonly userId: string
  readonly changes: RecoveryChanges
  /** The run stopped after some of its actions (`actions` lists the ones that happened). */
  readonly partial?: boolean
  /** With `partial`: the error code that stopped it. */
  readonly error?: string
}

/** Writes a record; rejects when it could not be written. */
export type RecoveryAuditWriter = (record: RecoveryAuditRecord) => Promise<void>

/** Who ran the command, from the operating system. */
export interface RecoveryOperator {
  readonly osUser: string | null
  readonly sudoUser: string | null
  readonly host: string
}

/**
 * The operator, from the operating system: the account the process runs as (`os.userInfo()`;
 * `null` where it can't be read) and, under `sudo`, who ran `sudo` (`SUDO_USER`).
 *
 * @example
 * operatorIdentity() // { osUser: 'deploy', sudoUser: null, host: 'app-1' }
 */
export function operatorIdentity(): RecoveryOperator {
  let osUser: string | null
  try {
    osUser = userInfo().username
  } catch {
    osUser = null
  }
  const sudo = process.env['SUDO_USER']
  return Object.freeze({
    osUser,
    sudoUser: typeof sudo === 'string' && sudo !== '' ? sudo : null,
    host: hostname(),
  })
}

/** The fields of the log record (the message is `auth.recover`). */
export function auditFields(
  record: RecoveryAuditRecord,
  operator: RecoveryOperator = operatorIdentity(),
): Readonly<Record<string, unknown>> {
  return Object.freeze({
    event: 'auth.recover',
    actions: [...record.actions],
    userId: record.userId,
    changes: { ...record.changes },
    ...(record.partial ? { partial: true, error: record.error ?? 'unexpected_error' } : {}),
    operator: { ...operator },
    via: 'cli',
  })
}

/** How long writing the record may take before it counts as failed. */
const WRITE_TIMEOUT_MS = 5000

/**
 * The writer for an app: the framework's log manager built from the app's `config/logging.ts`
 * and environment, exactly as the app builds it.
 *
 * @example
 * ```ts
 * const audit = appRecoveryAudit({ root: '/srv/acme', environment: 'production' })
 * await audit({ actions: ['reset-password'], userId: '42', changes })
 * ```
 */
export function appRecoveryAudit(project: {
  readonly root: string
  readonly environment: string
}): RecoveryAuditWriter {
  return async (record) => {
    const { createAppLogManager } = await import('@strutvane/framework/log')
    const manager = createAppLogManager({
      config: await loadAppConfig(project.root, 'logging'),
      env: process.env,
      root: project.root,
      appEnv: project.environment,
    })
    const fields = auditFields(record)
    const audit = manager.build({ driver: 'single', name: 'auth_audit', level: 'debug' })
    audit.notice('auth.recover', fields)
    manager.channel().warning('auth.recover', fields)
    const written = await audit.drain(WRITE_TIMEOUT_MS)
    const stats = audit.stats()
    await manager.close(WRITE_TIMEOUT_MS)
    if (!written.flushed || stats.dropped > 0 || stats.primaryFailures > 0 || stats.fallbackActive)
      throw new Error('storage/logs/auth_audit.log could not be written')
  }
}
