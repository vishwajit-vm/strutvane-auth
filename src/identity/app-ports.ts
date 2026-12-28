/**
 * The two ports the identity engine takes from a booted app: the mailer and the event sink.
 *
 * One place, so the running app (`provider.ts`) and the operator commands (`auth:recover`,
 * `auth:user:password`, through {@link bootAppPorts}) hand the engine the SAME mailer and the
 * same domain events: a password reset from the terminal mails the owner and reaches the app's
 * listeners (audit, alerts) exactly as one made in the browser does.
 *
 * - mailer: what the app bound to {@link AuthMailerToken}; without a binding, a stand-in that
 *   logs that a mail was not sent (never the mail: it can carry a secret link), and `mails` is
 *   `false` so a command can say nobody was mailed.
 * - events: the engine's events published on the framework event bus ({@link domainEventSink}).
 *
 * @module
 */
import { loadApplication } from '@strutvane/framework'
import type { Logger } from '@strutvane/framework/contracts'
import { type Application, EventBusToken, LoggerToken } from '@strutvane/framework/core'
import type { AuthEventSink } from '../engine/ports/events.ts'
import type { AuthMailer } from '../engine/ports/mailer.ts'
import { domainEventSink } from '../events.ts'
import { AuthMailerToken } from '../tokens.ts'

/** The engine's ports from an app. */
export interface IdentityPorts {
  readonly mailer: AuthMailer
  readonly events: AuthEventSink
  /** `true` when the app bound a mailer, so mail really goes out. */
  readonly mails: boolean
}

/** The part of the framework `Application` {@link identityPorts} reads. */
export type PortSource = Pick<Application, 'container' | 'make'>

/**
 * The mailer and event sink of a registered (or booted) app.
 *
 * @example
 * ```ts
 * const { mailer, events } = identityPorts(app, app.make(LoggerToken))
 * await createAppIdentity({ ...settings, mailer, events })
 * ```
 */
export function identityPorts(app: PortSource, logger: Logger): IdentityPorts {
  const mails = app.container.has(AuthMailerToken)
  const mailer: AuthMailer = mails
    ? app.make(AuthMailerToken)
    : {
        // Never log the mail itself: it carries a secret link.
        send: async (mail) =>
          logger.warn('auth: a mail was not sent because no mailer is bound (AuthMailerToken)', {
            kind: mail.kind,
          }),
      }
  return { mailer, events: domainEventSink(app.make(EventBusToken), logger), mails }
}

/** The app's ports for one operator command; `close()` shuts the app down again. */
export interface CommandPorts {
  /** Absent when the app could not be booted (then nobody is mailed and no event is published). */
  readonly ports?: IdentityPorts
  /** Why there are no ports, or no mail: shown to the operator. */
  readonly reason?: string
  close(): Promise<void>
}

/**
 * Boot the app in `root` for its mailer and event bus, for an operator command. Best effort: a
 * command that gets someone back in must not fail because, say, the mail settings are broken, so
 * a failed boot resolves with a `reason` and no ports (the command then says nobody was mailed).
 * Booting runs the app's providers, the same as `npm run dev` would.
 *
 * @example
 * ```ts
 * const app = await bootAppPorts(root)
 * try { await openIdentityAdmin({ root, ...app.ports }) } finally { await app.close() }
 * ```
 */
export async function bootAppPorts(root: string): Promise<CommandPorts> {
  let app: Application | undefined
  try {
    app = await loadApplication(root)
    await app.boot()
    const ports = identityPorts(app, app.make(LoggerToken))
    const booted = app
    return {
      ports,
      ...(ports.mails ? {} : { reason: 'no mailer is bound (AuthMailerToken)' }),
      close: async () => {
        await booted.shutdown()
      },
    }
  } catch (error) {
    await app?.shutdown().catch(() => undefined)
    return { reason: `the app did not boot: ${bootFailure(error)}`, close: async () => undefined }
  }
}

/** A boot failure, short and without connection strings (they can carry a password). */
function bootFailure(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error)
  const line = message.split(/\r?\n/, 1)[0] ?? ''
  return line.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '<url>').slice(0, 200)
}
