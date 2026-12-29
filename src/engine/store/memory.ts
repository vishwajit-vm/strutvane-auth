/**
 * In-memory implementations of {@link AuthStore} and {@link CounterStore}, for tests and demos.
 *
 * Single process only. Every method completes synchronously inside its promise, so the atomic
 * operations (consume, advance) are atomic within the process by construction.
 *
 * @module
 */

import { TEAM_OWNER_ROLE } from '../config.ts'
import type { Clock } from '../ports/clock.ts'
import { systemClock } from '../ports/clock.ts'
import type { CounterStore } from '../ports/counter-store.ts'
import type { AuthLogger } from '../ports/events.ts'
import type {
  AuthStore,
  InvitationRecord,
  MemberRecord,
  OneTimePurpose,
  OneTimeRecord,
  PasskeyRecord,
  SessionRecord,
  SignInCredential,
  TeamRecord,
  TokenRecord,
  UserRecord,
  WaysIn,
} from '../ports/store.ts'
import { wayIn } from './impact.ts'
import { newMembershipId } from './membership-id.ts'
import { sessionMethodReader } from './session-method.ts'
import { byUserId } from './user-order.ts'

/** Options for {@link memoryAuthStore}. */
export interface MemoryAuthStoreOptions {
  /** Where the store reports rows it reads in a safe way instead of throwing (auth#36). */
  readonly logger?: AuthLogger
}

/**
 * A fresh, empty in-memory auth store.
 *
 * @example
 * ```ts
 * const store = memoryAuthStore()
 * ```
 */
export function memoryAuthStore(options: MemoryAuthStoreOptions = {}): AuthStore {
  const methodOf = sessionMethodReader('memory', options.logger)
  /**
   * A session as the SQL stores would read it back: an unknown method reads as `'unknown'`, with
   * the value as written kept in `storedMethod` (auth#36).
   */
  const read = (s: SessionRecord): SessionRecord => {
    if (s.method === 'unknown') return s
    const method = methodOf(s.method)
    return method === 'unknown' ? { ...s, method, storedMethod: s.method } : s
  }
  const users = new Map<string, UserRecord>()
  const roles = new Map<string, readonly string[]>()
  const sessions = new Map<string, SessionRecord>()
  const oneTime = new Map<string, OneTimeRecord>()
  const recovery = new Map<string, Set<string>>()
  const passkeys = new Map<string, PasskeyRecord>()
  const tokens = new Map<string, TokenRecord>()
  const teams = new Map<string, TeamRecord>()
  const members = new Map<string, MemberRecord>()
  // `team_members.seq` and `membership_id` (auth#32), as in SQL: a new row gets the next number and
  // a new random id; a role change keeps both. A made id that repeats another row's is refused
  // like the SQL unique index refuses it, and nothing is written.
  let memberSeq = 0
  const withIds = (m: MemberRecord): MemberRecord => {
    const existing = members.get(mKey(m.teamId, m.userId))
    memberSeq++
    if (existing && typeof existing.membershipId === 'string')
      return {
        teamId: m.teamId,
        userId: m.userId,
        role: m.role,
        seq: existing.seq,
        membershipId: existing.membershipId,
      }
    const membershipId = newMembershipId()
    for (const other of members.values())
      if (other.membershipId === membershipId)
        throw new Error('duplicate membership id (team_members.membership_id is unique)')
    return {
      teamId: m.teamId,
      userId: m.userId,
      role: m.role,
      seq: existing?.seq ?? memberSeq,
      membershipId,
    }
  }
  const invitations = new Map<string, InvitationRecord>()
  /** The last-owner guarded role change; synchronous between the check and the write. */
  const changeRole = (
    teamId: string,
    userId: string,
    role: string | null,
  ): 'ok' | 'not-found' | 'last-admin' => {
    const m = members.get(mKey(teamId, userId))
    if (!m) return 'not-found'
    const otherAdmin = [...members.values()].some(
      (o) => o.teamId === teamId && o.userId !== userId && o.role === TEAM_OWNER_ROLE,
    )
    if (m.role === TEAM_OWNER_ROLE && role !== TEAM_OWNER_ROLE && !otherAdmin) return 'last-admin'
    if (role === null) members.delete(mKey(teamId, userId))
    else members.set(mKey(teamId, userId), { ...m, role })
    return 'ok'
  }
  const otKey = (digest: string, purpose: OneTimePurpose): string => `${purpose}:${digest}`
  const mKey = (teamId: string, userId: string): string => `${teamId}:${userId}`

  return {
    async createUser(user) {
      for (const u of users.values()) if (u.email === user.email) return undefined
      users.set(user.id, user)
      return user
    },
    async findUserById(id) {
      return users.get(id)
    },
    async findUserByEmail(email) {
      for (const u of users.values()) if (u.email === email) return u
      return undefined
    },
    async updateUser(id, patch) {
      const u = users.get(id)
      if (u) users.set(id, { ...u, ...patch })
    },
    async advanceTotpStep(userId, step) {
      const u = users.get(userId)
      if (!u || (u.twoFactorLastStep !== null && u.twoFactorLastStep >= step)) return false
      users.set(userId, { ...u, twoFactorLastStep: step })
      return true
    },
    async listUserRoles(userId) {
      return roles.get(userId) ?? []
    },
    async setUserRoles(userId, list) {
      roles.set(userId, [...new Set(list)])
    },
    async listUserIdsWithRole(role) {
      return [...roles.entries()]
        .filter(([userId, list]) => list.includes(role) && users.has(userId))
        .map(([userId]) => userId)
        .sort(byUserId)
    },
    async bumpCredentialsEpoch(userId) {
      const u = users.get(userId)
      if (!u) return undefined
      const credentialsEpoch = (u.credentialsEpoch ?? 0) + 1
      users.set(userId, { ...u, credentialsEpoch })
      return credentialsEpoch
    },

    async createSession(session) {
      sessions.set(session.digest, session)
    },
    async findSession(digest) {
      const s = sessions.get(digest)
      return s ? read(s) : undefined
    },
    async updateSession(digest, patch) {
      const s = sessions.get(digest)
      if (s) sessions.set(digest, { ...s, ...patch })
    },
    async deleteSession(digest) {
      sessions.delete(digest)
    },
    async deleteUserSessions(userId, exceptDigest) {
      let n = 0
      for (const [d, s] of sessions)
        if (s.userId === userId && d !== exceptDigest) {
          sessions.delete(d)
          n++
        }
      return n
    },
    async listUserSessions(userId) {
      return [...sessions.values()].filter((s) => s.userId === userId).map(read)
    },

    async putOneTime(record) {
      oneTime.set(otKey(record.digest, record.purpose), record)
    },
    async findOneTime(digest, purpose) {
      return oneTime.get(otKey(digest, purpose))
    },
    async consumeOneTime(digest, purpose) {
      const key = otKey(digest, purpose)
      const r = oneTime.get(key)
      oneTime.delete(key)
      return r
    },
    async deleteUserOneTime(userId, purpose) {
      for (const [k, r] of oneTime)
        if (r.userId === userId && r.purpose === purpose) oneTime.delete(k)
    },

    async replaceRecoveryCodes(userId, digests) {
      recovery.set(userId, new Set(digests))
    },
    async consumeRecoveryCode(userId, digest) {
      return recovery.get(userId)?.delete(digest) ?? false
    },
    async countRecoveryCodes(userId) {
      return recovery.get(userId)?.size ?? 0
    },

    async addPasskey(passkey) {
      passkeys.set(passkey.id, passkey)
    },
    async findPasskeyByCredentialId(credentialId) {
      for (const p of passkeys.values()) if (p.credentialId === credentialId) return p
      return undefined
    },
    async listPasskeys(userId) {
      return [...passkeys.values()]
        .filter((p) => p.userId === userId)
        .sort((a, b) => a.createdAt - b.createdAt)
    },
    async updatePasskey(id, patch) {
      const p = passkeys.get(id)
      if (p) passkeys.set(id, { ...p, ...patch })
    },
    async advancePasskeyCounter(id, expected, patch) {
      const p = passkeys.get(id)
      if (!p || p.counter !== expected) return false
      passkeys.set(id, { ...p, ...patch })
      return true
    },
    async deletePasskey(userId, id) {
      const p = passkeys.get(id)
      if (!p || p.userId !== userId) return false
      return passkeys.delete(id)
    },
    async deletePasskeyKeepingSignIn(userId, id, counted, options = {}) {
      // One synchronous step (no await between the check and the delete): atomic in-process.
      const p = passkeys.get(id)
      const user = users.get(userId)
      if (!p || p.userId !== userId || !user) return 'not-found'
      const otherWayIn: Record<SignInCredential, () => boolean> = {
        password: () => user.passwordHash !== null,
        passkey: () => [...passkeys.values()].some((o) => o.userId === userId && o.id !== id),
      }
      const last = !counted.some((kind) => otherWayIn[kind]())
      if (last && options.allowLast !== true) return 'last-sign-in-method'
      passkeys.delete(id)
      return last ? 'ok-last' : 'ok'
    },

    async addToken(token) {
      // As the SQL stores: the legacy row-key binding is never written (auth#32).
      const { teamMemberSeq: _legacy, ...row } = token
      tokens.set(token.id, row)
    },
    async findTokenByDigest(digest) {
      for (const t of tokens.values()) if (t.digest === digest) return t
      return undefined
    },
    async listTokens(userId) {
      return [...tokens.values()].filter((t) => t.userId === userId)
    },
    async touchToken(id, at) {
      const t = tokens.get(id)
      if (t) tokens.set(id, { ...t, lastUsedAt: at })
    },
    async deleteToken(userId, id) {
      const t = tokens.get(id)
      if (!t || t.userId !== userId) return false
      return tokens.delete(id)
    },
    async deleteTeamTokens(userId, teamId) {
      let n = 0
      for (const [id, t] of tokens)
        if (t.userId === userId && t.teamId === teamId) {
          tokens.delete(id)
          n++
        }
      return n
    },
    async deleteUserTokens(userId) {
      let n = 0
      for (const [id, t] of tokens)
        if (t.userId === userId) {
          tokens.delete(id)
          n++
        }
      return n
    },
    async listAllTokens() {
      return [...tokens.values()].map((t) => ({ id: t.id, userId: t.userId }))
    },
    async credentialImpact({ before, after, now }) {
      const withPasskey = new Set([...passkeys.values()].map((p) => p.userId))
      const way = (ways: WaysIn, user: UserRecord): boolean =>
        wayIn(
          ways,
          {
            password: user.passwordHash !== null,
            passkey: withPasskey.has(user.id),
            always: true,
            never: false,
          },
          (terms) => terms.some(Boolean),
        )
      let twoFactorUsers = 0
      let strandedUsers = 0
      for (const user of users.values()) {
        if (user.twoFactorConfirmedAt !== null && user.twoFactorSecret !== null) twoFactorUsers++
        if (way(before, user) && !way(after, user)) strandedUsers++
      }
      return {
        twoFactorUsers,
        passkeyUsers: withPasskey.size,
        strandedUsers,
        liveTokens: [...tokens.values()].filter((t) => t.expiresAt === null || t.expiresAt > now)
          .length,
        teams: teams.size,
        teamMembers: members.size,
      }
    },

    async createTeam(team, owner) {
      if (team.slug !== null && [...teams.values()].some((t) => t.slug === team.slug)) return false
      // The owner row first: a refused id writes neither (one transaction in SQL).
      const row = withIds(owner)
      teams.set(team.id, team)
      members.set(mKey(owner.teamId, owner.userId), row)
      return true
    },
    async findTeam(id) {
      return teams.get(id)
    },
    async findTeamBySlug(slug) {
      return [...teams.values()].find((t) => t.slug === slug)
    },
    async findMember(teamId, userId) {
      return members.get(mKey(teamId, userId))
    },
    async listMembers(teamId) {
      return [...members.values()].filter((m) => m.teamId === teamId)
    },
    async listUserTeams(userId) {
      return [...members.values()].filter((m) => m.userId === userId)
    },
    async putMember(member) {
      members.set(mKey(member.teamId, member.userId), withIds(member))
    },
    async ensureMembershipId(teamId, userId) {
      const m = members.get(mKey(teamId, userId))
      if (!m) return undefined
      if (typeof m.membershipId === 'string') return m.membershipId
      const row = withIds(m)
      members.set(mKey(teamId, userId), row)
      return typeof row.membershipId === 'string' ? row.membershipId : undefined
    },
    async removeMember(teamId, userId) {
      members.delete(mKey(teamId, userId))
    },
    async renameTeamRole(from, to) {
      let changed = 0
      for (const [key, m] of members)
        if (m.role === from) {
          members.set(key, { ...m, role: to })
          changed++
        }
      for (const [key, i] of invitations)
        if (i.role === from) {
          invitations.set(key, { ...i, role: to })
          changed++
        }
      return changed
    },
    async changeMemberRole(teamId, userId, role) {
      return changeRole(teamId, userId, role)
    },
    async removeMemberWithTokens(teamId, userId) {
      // One synchronous step (no await between): the row and its tokens go together.
      const outcome = changeRole(teamId, userId, null)
      if (outcome === 'ok')
        for (const [id, t] of tokens)
          if (t.userId === userId && t.teamId === teamId) tokens.delete(id)
      return outcome
    },
    async addInvitation(invitation) {
      invitations.set(invitation.id, invitation)
    },
    async findInvitationByDigest(digest) {
      for (const i of invitations.values()) if (i.digest === digest) return i
      return undefined
    },
    async listInvitations(teamId) {
      return [...invitations.values()].filter((i) => i.teamId === teamId)
    },
    async consumeInvitation(id) {
      const i = invitations.get(id)
      invitations.delete(id)
      return i
    },
  }
}

/**
 * An in-memory {@link CounterStore}. Not shared between processes: production needs the
 * framework's shared cache (review F-22).
 */
export function memoryCounterStore(clock: Clock = systemClock): CounterStore {
  const entries = new Map<string, { value: number; expiresAt: number }>()
  const live = (key: string) => {
    const e = entries.get(key)
    if (e && e.expiresAt <= clock.now()) {
      entries.delete(key)
      return undefined
    }
    return e
  }
  return {
    async increment(key, ttlMs) {
      const e = live(key)
      if (e) {
        e.value++
        return e.value
      }
      entries.set(key, { value: 1, expiresAt: clock.now() + ttlMs })
      return 1
    },
    async get(key) {
      return live(key)?.value
    },
    async set(key, value, ttlMs) {
      entries.set(key, { value, expiresAt: clock.now() + ttlMs })
    },
    async delete(key) {
      entries.delete(key)
    },
  }
}
