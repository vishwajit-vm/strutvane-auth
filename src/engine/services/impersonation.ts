/**
 * Admin impersonation ("sign in as this user" for support).
 *
 * - Only users with the global `admin` role, with a recent password confirmation.
 * - Never another admin (no lateral movement between admins), never yourself, never nested.
 * - Audited: `impersonation.started` / `impersonation.stopped` carry both ids.
 * - The impersonation session is a NEW session id with `impersonatorId` set and a 1-hour absolute
 *   lifetime; the admin's own session is ended, so nothing of the admin's privileges rides along.
 *   `AuthState.impersonator` is the banner flag the UI must show.
 * - While impersonating, the target's credentials, second factors, tokens and sessions cannot be
 *   changed (`assertNotImpersonating` in every such service).
 * - One-click leave: `stop()` ends the impersonation session and SIGNS OUT (204). It never starts an
 *   admin session: the impersonation cookie is all the request carries, and a session minted from
 *   it would be an admin session that no admin password, passkey or second factor produced (and
 *   would outlive a demotion that happened meanwhile). The admin signs in again.
 * - Re-checked on every request (`activeSession`): turning the feature off, removing the admin's
 *   role or making the target an admin ends a running impersonation at once.
 *
 * @module
 */

import { type AuthDeps, emit, requireFeature } from '../core/deps.ts'
import {
  carriedMethod,
  endSession,
  epochOf,
  IMPERSONATOR_ROLE,
  impersonationStillAllowed,
  readSession,
  requireActive,
  requireRecentConfirmation,
  startSession,
} from '../core/sessions.ts'
import { AuthError } from '../errors.ts'
import type { AuthRequest } from '../ports/cookies.ts'

/** The role allowed to impersonate (and protected from being impersonated). */
export const ADMIN_ROLE: string = IMPERSONATOR_ROLE

const IMPERSONATION_MS = 60 * 60_000

/** Impersonation operations (feature `impersonation`). */
export interface ImpersonationService {
  /**
   * Start impersonating `userId`.
   *
   * @example
   * ```ts
   * await auth.impersonation.start(req, { userId }) // POST /impersonate/:user
   * ```
   */
  start(req: AuthRequest, input: { readonly userId: unknown }): Promise<void>
  /**
   * Leave the impersonation: the impersonation session ends and the browser is signed out. The
   * admin signs in again; no admin session is ever made from the impersonation cookie.
   *
   * @example
   * ```ts
   * await auth.impersonation.stop(req) // DELETE /impersonate → 204
   * ```
   */
  stop(req: AuthRequest): Promise<void>
}

/** Build the {@link ImpersonationService}. */
export function impersonationService(deps: AuthDeps): ImpersonationService {
  return {
    async start(req, input) {
      requireFeature(deps, 'impersonation')
      const active = await requireActive(deps, req)
      if (active.session.impersonatorId !== null) throw new AuthError('forbidden')
      if (!(await deps.store.listUserRoles(active.user.id)).includes(ADMIN_ROLE))
        throw new AuthError('forbidden')
      requireRecentConfirmation(deps, active, { always: true })
      if (typeof input.userId !== 'string') throw new AuthError('not_found')
      const target = await deps.store.findUserById(input.userId)
      if (!target) throw new AuthError('not_found')
      if (
        target.id === active.user.id ||
        (await deps.store.listUserRoles(target.id)).includes(ADMIN_ROLE)
      )
        throw new AuthError('forbidden')
      await startSession(deps, req, {
        userId: target.id,
        state: 'active',
        ...carriedMethod(active.session),
        remember: false,
        impersonatorId: active.user.id,
        lifetimeMs: Math.min(IMPERSONATION_MS, deps.config.sessions.absoluteMs),
        // The session is the target's: it lives only while the target's credentials do.
        credentialsEpoch: epochOf(target),
      })
      await emit(deps, req, {
        type: 'impersonation.started',
        adminId: active.user.id,
        userId: target.id,
      })
    },

    async stop(req) {
      requireFeature(deps, 'impersonation')
      const session = await readSession(deps, req)
      if (!session || session.impersonatorId === null) throw new AuthError('not_found')
      // Re-check like every request does: a demoted (or deleted) admin, or a target who became an
      // admin, ends the impersonation without an audit entry naming them as the actor.
      const allowed = session.state === 'active' && (await impersonationStillAllowed(deps, session))
      if (allowed)
        // Recorded while the impersonation session still exists, so the actor is the admin.
        await emit(deps, req, {
          type: 'impersonation.stopped',
          adminId: session.impersonatorId,
          userId: session.userId,
        })
      // Signed out, either way. No admin session is ever started from an impersonation cookie.
      await endSession(deps, req)
    },
  }
}
