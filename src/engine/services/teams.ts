/**
 * Teams: creation, invitations, roles, switching and the current team.
 *
 * Tenancy ENFORCEMENT (scoping queries, RLS) belongs to the framework (spike 11's tenant scope);
 * this service only decides membership and exposes the current team, re-reading the membership on
 * every request so a removed member loses access immediately.
 *
 * - **Roles** are the app's TEAM roles (`config.tenantRoles`: `owner` plus the tenant roles of
 *   the role map, or of the preset). They are kept apart from the global (platform) roles: a team
 *   role is never `admin`, and a platform role is never given inside a team. Only `owner` manages
 *   members and invitations here; the other roles mean what the app's policies say. A team always
 *   keeps at least one owner. Anyone who can sign up can create a team and own it, which is why
 *   `owner` is reserved for teams.
 * - **Invitations** are 256-bit tokens stored as keyed digests, expire (7 days), are single-use, and
 *   are bound to the invited EMAIL: only a signed-in user with exactly that (normalised, and, when
 *   verification is on, verified) address can accept. A forwarded invitation is useless. Joining
 *   a team always takes that acceptance: no route adds an account directly. Inviting answers the
 *   same whether or not the address has an account (an owner cannot use it to look accounts up),
 *   and is budgeted per inviting account.
 * - **Switching** teams is a privilege change, so the session id rotates.
 * - **No grants while impersonating:** invite, role changes and accepting are refused, so an
 *   impersonating admin cannot leave with access to the user's teams.
 * - Teams a user is not in answer `not_found`, never `forbidden`: ids do not confirm existence.
 *
 * @module
 */

import { TEAM_OWNER_ROLE } from '../config.ts'
import { type AuthDeps, emit, requireFeature, sendMail } from '../core/deps.ts'
import {
  type ActiveSession,
  assertNotImpersonating,
  requireActive,
  rotateSession,
} from '../core/sessions.ts'
import { newId, randomSecret } from '../crypto/random.ts'
import { AuthError } from '../errors.ts'
import { parseEmail } from '../password/email.ts'
import type { AuthRequest } from '../ports/cookies.ts'
import type { MemberRecord, TeamRecord, UserRecord } from '../ports/store.ts'
import { parseSecret } from '../tokens/formats.ts'

/** The current team as the framework sees it (the tenant for this request). */
export interface CurrentTeam {
  readonly id: string
  readonly name: string
  /** The team's URL-safe handle, or `null` (personal teams, teams created without one). */
  readonly slug: string | null
  readonly role: string
}

/** An invitation as listed for team owners (no token). */
export interface InvitationView {
  readonly id: string
  readonly email: string
  readonly role: string
  readonly expiresAt: number
}

/** Team operations (feature `teams`). */
export interface TeamService {
  /**
   * Create a team; the creator becomes its owner and it becomes their current team.
   *
   * @example
   * ```ts
   * const team = await auth.teams.create(req, { name: 'Acme' })
   * ```
   */
  create(
    req: AuthRequest,
    input: { readonly name: unknown; readonly slug?: unknown },
  ): Promise<CurrentTeam>
  /** The signed-in user's current team, or `null` (the framework's tenant for this request). */
  current(req: AuthRequest): Promise<CurrentTeam | null>
  /** Every team the user belongs to. */
  list(req: AuthRequest): Promise<readonly CurrentTeam[]>
  /** Make another team current (rotates the session id). */
  switch(req: AuthRequest, input: { readonly teamId: unknown }): Promise<CurrentTeam>
  /**
   * Invite an email address (team owners only) with a team role.
   *
   * @example
   * ```ts
   * await auth.teams.invite(req, { teamId, email: 'vic@acme.test', role: 'member' })
   * ```
   */
  invite(
    req: AuthRequest,
    input: { readonly teamId: unknown; readonly email: unknown; readonly role: unknown },
  ): Promise<InvitationView>
  /**
   * The team's pending invitations (team owners only), oldest first, without their tokens.
   * Expired ones are left out: their links no longer work.
   *
   * @example
   * ```ts
   * const pending = await auth.teams.invitations(req, { teamId })
   * ```
   */
  invitations(
    req: AuthRequest,
    input: { readonly teamId: unknown },
  ): Promise<readonly InvitationView[]>
  /**
   * Withdraw a pending invitation (team owners only): its link stops working at once. An id that
   * is not a pending invitation of THIS team answers `not_found`, like an unknown one.
   *
   * @example
   * ```ts
   * await auth.teams.revokeInvitation(req, { teamId, invitationId })
   * ```
   */
  revokeInvitation(
    req: AuthRequest,
    input: { readonly teamId: unknown; readonly invitationId: unknown },
  ): Promise<void>
  /** Accept an invitation as the signed-in user (the email must match). */
  accept(req: AuthRequest, input: { readonly token: unknown }): Promise<CurrentTeam>
  members(req: AuthRequest, input: { readonly teamId: unknown }): Promise<readonly MemberRecord[]>
  changeRole(
    req: AuthRequest,
    input: { readonly teamId: unknown; readonly userId: unknown; readonly role: unknown },
  ): Promise<void>
  /** Remove a member (owners), or leave (anyone, for themselves). The last owner cannot go. */
  removeMember(
    req: AuthRequest,
    input: { readonly teamId: unknown; readonly userId: unknown },
  ): Promise<void>
}

/** A team slug: lowercase letters, digits and inner hyphens, 1-63 characters (a DNS label). */
const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

/**
 * `undefined`/`null` (no slug) or a valid slug; anything else is a validation failure.
 *
 * @example
 * parseTeamSlug('acme') // 'acme'
 */
export function parseTeamSlug(value: unknown): string | null {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string' || !SLUG.test(value))
    throw new AuthError('validation_failed', { issues: [{ field: 'slug', code: 'invalid' }] })
  return value
}

/**
 * Validate a team name (1-100 characters after trimming).
 *
 * @example
 * parseTeamName(' Acme ') // 'Acme'
 */
export function parseTeamName(value: unknown): string {
  if (typeof value !== 'string' || value.trim().length < 1 || value.trim().length > 100)
    throw new AuthError('validation_failed', { issues: [{ field: 'name', code: 'invalid' }] })
  return value.trim()
}

/** Create the personal team a new user gets when teams are on (Laravel's teams kit). */
export async function createPersonalTeam(
  deps: AuthDeps,
  req: AuthRequest | undefined,
  user: UserRecord,
): Promise<TeamRecord> {
  const team: TeamRecord = {
    id: newId(),
    name: `${user.name}'s team`.slice(0, 100),
    slug: null,
    personal: true,
    createdAt: deps.clock.now(),
  }
  await deps.store.createTeam(team, { teamId: team.id, userId: user.id, role: TEAM_OWNER_ROLE })
  await deps.store.updateUser(user.id, { currentTeamId: team.id })
  await emit(deps, req, { type: 'team.created', userId: user.id, teamId: team.id })
  return team
}

/** Build the {@link TeamService}. */
export function teamService(deps: AuthDeps): TeamService {
  const roles = deps.config.tenantRoles

  const signedIn = async (req: AuthRequest): Promise<ActiveSession> => {
    requireFeature(deps, 'teams')
    return requireActive(deps, req)
  }

  /**
   * For operations that GRANT access (invite, change a role, accept): refused while an admin
   * impersonates, because the grant would outlive the impersonation (inviting yourself into the
   * user's team, promoting a colleague). Same reasoning as tokens being refused.
   */
  const grantingAs = async (req: AuthRequest): Promise<ActiveSession> => {
    const active = await signedIn(req)
    assertNotImpersonating(active)
    return active
  }

  /** The caller's membership of `teamId`; not_found when they are not a member (or it is not an id). */
  const membership = async (
    active: ActiveSession,
    teamId: unknown,
  ): Promise<{ team: TeamRecord; member: MemberRecord }> => {
    if (typeof teamId !== 'string') throw new AuthError('not_found')
    const member = await deps.store.findMember(teamId, active.user.id)
    const team = member ? await deps.store.findTeam(teamId) : undefined
    if (!member || !team) throw new AuthError('not_found')
    return { team, member }
  }

  const ownerOf = async (active: ActiveSession, teamId: unknown) => {
    const m = await membership(active, teamId)
    if (m.member.role !== TEAM_OWNER_ROLE) throw new AuthError('forbidden')
    return m
  }

  const parseRole = (value: unknown): string => {
    if (typeof value !== 'string' || !roles.includes(value))
      throw new AuthError('validation_failed', { issues: [{ field: 'role', code: 'invalid' }] })
    return value
  }

  const current = async (active: ActiveSession): Promise<CurrentTeam | null> => {
    const teamId = active.user.currentTeamId
    if (teamId === null) return null
    const member = await deps.store.findMember(teamId, active.user.id)
    const team = member ? await deps.store.findTeam(teamId) : undefined
    return member && team
      ? { id: team.id, name: team.name, slug: team.slug, role: member.role }
      : null
  }

  return {
    async create(req, input) {
      const active = await signedIn(req)
      const team: TeamRecord = {
        id: newId(),
        name: parseTeamName(input.name),
        slug: parseTeamSlug(input.slug),
        personal: false,
        createdAt: deps.clock.now(),
      }
      const owner = { teamId: team.id, userId: active.user.id, role: TEAM_OWNER_ROLE }
      if (!(await deps.store.createTeam(team, owner)))
        throw new AuthError('validation_failed', { issues: [{ field: 'slug', code: 'taken' }] })
      await deps.store.updateUser(active.user.id, { currentTeamId: team.id })
      await rotateSession(deps, req, active.session)
      await emit(deps, req, { type: 'team.created', userId: active.user.id, teamId: team.id })
      return { id: team.id, name: team.name, slug: team.slug, role: TEAM_OWNER_ROLE }
    },

    async current(req) {
      if (!deps.config.features.teams) return null
      return current(await requireActive(deps, req))
    },

    async list(req) {
      const active = await signedIn(req)
      const out: CurrentTeam[] = []
      for (const m of await deps.store.listUserTeams(active.user.id)) {
        const team = await deps.store.findTeam(m.teamId)
        if (team) out.push({ id: team.id, name: team.name, slug: team.slug, role: m.role })
      }
      return out
    },

    async switch(req, input) {
      const active = await signedIn(req)
      const { team, member } = await membership(active, input.teamId)
      await deps.store.updateUser(active.user.id, { currentTeamId: team.id })
      await rotateSession(deps, req, active.session)
      await emit(deps, req, { type: 'team.switched', userId: active.user.id, teamId: team.id })
      return { id: team.id, name: team.name, slug: team.slug, role: member.role }
    },

    async invite(req, input) {
      const active = await grantingAs(req)
      const { team } = await ownerOf(active, input.teamId)
      const email = parseEmail(input.email)
      if (email === undefined)
        throw new AuthError('validation_failed', { issues: [{ field: 'email', code: 'invalid' }] })
      const role = parseRole(input.role)
      // Every invitation mails an address the inviter chose, and every user admins a personal team,
      // so without a budget any account is a free mail cannon. Keyed on the inviting ACCOUNT, so
      // spreading the mails over several teams does not reset it.
      const retry = await deps.limiter.hit([
        [`invite:acct:${active.user.id}`, deps.config.limits.invitePerAccount],
      ])
      if (retry !== undefined) throw new AuthError('rate_limited', { retryAfterSeconds: retry })
      const token = randomSecret()
      const now = deps.clock.now()
      const invitation = {
        id: newId(),
        teamId: team.id,
        email,
        role,
        digest: deps.keys.digest('team-invitation', token),
        invitedBy: active.user.id,
        createdAt: now,
        expiresAt: now + deps.config.links.invitationMs,
      }
      const answer = { id: invitation.id, email, role, expiresAt: invitation.expiresAt }
      // The answer never depends on whether the address has an account: an invitation goes to an
      // ADDRESS, and only its owner decides (by accepting) whether that account joins. Someone
      // who is already a member gets the same answer, and nothing is stored or mailed (the owner
      // sees the roster anyway, and a second invitation would change nothing).
      const invitee = await deps.store.findUserByEmail(email)
      if (invitee && (await deps.store.findMember(team.id, invitee.id))) return answer
      await deps.store.addInvitation(invitation)
      sendMail(deps, {
        kind: 'team-invitation',
        to: email,
        teamName: team.name,
        role,
        url: `${deps.config.appUrl}${deps.config.links.invitationPath}/${token}`,
      })
      await emit(deps, req, {
        type: 'team.invitation.created',
        userId: active.user.id,
        teamId: team.id,
        invitationId: invitation.id,
      })
      return answer
    },

    async invitations(req, input) {
      const active = await signedIn(req)
      const { team } = await ownerOf(active, input.teamId)
      const now = deps.clock.now()
      return (await deps.store.listInvitations(team.id))
        .filter((i) => i.expiresAt > now)
        .map((i) => ({ id: i.id, email: i.email, role: i.role, expiresAt: i.expiresAt }))
    },

    async revokeInvitation(req, input) {
      const active = await signedIn(req)
      const { team } = await ownerOf(active, input.teamId)
      // Looked up among THIS team's invitations only: an owner of team A cannot withdraw (or
      // learn about) team B's invitations by sending its id under team A's path.
      const invitation =
        typeof input.invitationId === 'string'
          ? (await deps.store.listInvitations(team.id)).find((i) => i.id === input.invitationId)
          : undefined
      if (!invitation) throw new AuthError('not_found')
      // Single use: of two concurrent revokes (or a revoke racing the accept) only one wins.
      if (!(await deps.store.consumeInvitation(invitation.id))) throw new AuthError('not_found')
      await emit(deps, req, {
        type: 'team.invitation.revoked',
        userId: active.user.id,
        teamId: team.id,
        invitationId: invitation.id,
      })
    },

    async accept(req, input) {
      const active = await grantingAs(req)
      const token = parseSecret(input.token)
      if (token === undefined) throw new AuthError('invalid_token')
      const invitation = await deps.store.findInvitationByDigest(
        deps.keys.digest('team-invitation', token),
      )
      // Unknown, expired and "for someone else" all look the same.
      if (
        !invitation ||
        invitation.expiresAt <= deps.clock.now() ||
        invitation.email !== active.user.email
      )
        throw new AuthError('invalid_token')
      if (deps.config.features.emailVerification && active.user.emailVerifiedAt === null)
        throw new AuthError('email_not_verified')
      const consumed = await deps.store.consumeInvitation(invitation.id)
      // Expiry is judged at the consume, not only at the earlier lookup.
      if (!consumed || consumed.expiresAt <= deps.clock.now()) throw new AuthError('invalid_token')
      const team = await deps.store.findTeam(consumed.teamId)
      if (!team) throw new AuthError('invalid_token')
      if (!(await deps.store.findMember(team.id, active.user.id)))
        await deps.store.putMember({ teamId: team.id, userId: active.user.id, role: consumed.role })
      await deps.store.updateUser(active.user.id, { currentTeamId: team.id })
      await rotateSession(deps, req, active.session)
      await emit(deps, req, {
        type: 'team.invitation.accepted',
        userId: active.user.id,
        teamId: team.id,
        invitationId: consumed.id,
      })
      const member = await deps.store.findMember(team.id, active.user.id)
      return { id: team.id, name: team.name, slug: team.slug, role: member?.role ?? consumed.role }
    },

    async members(req, input) {
      const active = await signedIn(req)
      const { team } = await membership(active, input.teamId)
      // Team, user and role only: the row key and the membership id (what tokens are bound to,
      // auth#32) are the store's bookkeeping and never leave the server.
      return (await deps.store.listMembers(team.id)).map(({ teamId, userId, role }) => ({
        teamId,
        userId,
        role,
      }))
    },

    async changeRole(req, input) {
      const active = await grantingAs(req)
      const { team } = await ownerOf(active, input.teamId)
      const role = parseRole(input.role)
      if (typeof input.userId !== 'string') throw new AuthError('not_found')
      // One atomic store operation: a read-then-write check let two admins demote each other.
      const outcome = await deps.store.changeMemberRole(team.id, input.userId, role)
      if (outcome === 'not-found') throw new AuthError('not_found')
      if (outcome === 'last-admin') throw new AuthError('last_admin')
      await emit(deps, req, {
        type: 'team.member.changed',
        userId: active.user.id,
        teamId: team.id,
        memberId: input.userId,
        role,
      })
    },

    async removeMember(req, input) {
      const active = await signedIn(req)
      const { team, member } = await membership(active, input.teamId)
      if (typeof input.userId !== 'string') throw new AuthError('not_found')
      const leaving = input.userId === active.user.id
      if (!leaving && member.role !== TEAM_OWNER_ROLE) throw new AuthError('forbidden')
      // The membership and the user's tokens bound to this team end together, in one store
      // transaction (B-19): being added back later must not revive a token. The removed user's
      // current team is re-checked per request (current() returns null), so their sessions lose
      // the team immediately without touching them here.
      const outcome = await deps.store.removeMemberWithTokens(team.id, input.userId)
      if (outcome === 'not-found') {
        // Already gone: finish any token cleanup left behind (idempotent), then say so.
        await deps.store.deleteTeamTokens(input.userId, team.id)
        throw new AuthError('not_found')
      }
      if (outcome === 'last-admin') throw new AuthError('last_admin')
      await emit(deps, req, {
        type: 'team.member.changed',
        userId: active.user.id,
        teamId: team.id,
        memberId: input.userId,
        role: null,
      })
    },
  }
}
