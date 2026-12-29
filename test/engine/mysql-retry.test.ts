/**
 * auth#40: every MySQL/MariaDB store transaction (not only the two guards of auth#38) is retried
 * as a whole when InnoDB picks it as a deadlock victim, and runs once inside an app transaction.
 *
 * A scripted connection stands in for the server here: it records every statement of every
 * attempt and throws mysql2's `ER_LOCK_DEADLOCK` where a test says. That proves the wiring on every
 * run of the unit suite; the real-server proofs (a deadlock forced on MySQL 8.4 and MariaDB 11.4)
 * are in `test/integration/mysql-identity.test.ts`.
 */
import { mysqlGrammar, type SqlFragment } from '@strutvane/framework/database'
import { describe, expect, it } from 'vitest'
import { manualClock } from '../../src/engine/ports/clock.ts'
import type { CounterStore } from '../../src/engine/ports/counter-store.ts'
import type { AuthStore } from '../../src/engine/ports/store.ts'
import {
  type MysqlConnectionLike,
  mysqlAuthStore,
  mysqlCounterStore,
} from '../../src/engine/store/mysql.ts'
import { START } from './helpers/harness.ts'

/** What mysql2 throws for a deadlock (MySQL 8.4 and MariaDB 11.4 alike). */
const deadlock = () =>
  Object.assign(new Error('Deadlock found when trying to get lock; try restarting transaction'), {
    code: 'ER_LOCK_DEADLOCK',
    errno: 1213,
    sqlState: '40001',
  })

/** What mysql2 throws for a taken unique key. */
const duplicate = () =>
  Object.assign(new Error("Duplicate entry 't1' for key 'teams.teams_id_unique'"), {
    code: 'ER_DUP_ENTRY',
    errno: 1062,
    sqlState: '23000',
  })

type Reply = { readonly rows?: readonly Record<string, unknown>[]; readonly rowsAffected?: number }

/**
 * A connection that runs nothing: each statement is logged as `<attempt>: <first words>` and
 * answered by `reply`, which may throw (the error the server would send) for one attempt.
 */
function scripted(
  reply: (statement: string, attempt: number) => Reply,
  inTransaction = false,
): { readonly db: MysqlConnectionLike; readonly log: string[]; attempts(): number } {
  const log: string[] = []
  let attempt = 0
  let open = false
  const db: MysqlConnectionLike = {
    grammar: mysqlGrammar,
    inTransaction: () => inTransaction || open,
    async run(fragment: SqlFragment) {
      const text = mysqlGrammar.render(fragment).sql.replace(/\s+/g, ' ').trim()
      const head = text.split(' ').slice(0, 3).join(' ')
      log.push(`${attempt}: ${head}`)
      const r = reply(text, attempt)
      return { rows: r.rows ?? [], rowsAffected: r.rowsAffected ?? 0 }
    },
    async transaction<T>(fn: () => Promise<T>): Promise<T> {
      attempt++
      open = true
      try {
        return await fn()
      } finally {
        open = false
      }
    },
  }
  return { db, log, attempts: () => attempt }
}

interface Case {
  readonly name: string
  /** The call under test, on a store and a counter store over the scripted connection. */
  readonly call: (store: AuthStore, counters: CounterStore) => Promise<unknown>
  /** The answers; `fail` is the statement (by its start) that deadlocks in attempt 1. */
  readonly fail: string
  readonly reply: (statement: string, attempt: number) => Reply
  /** Every statement of the first (failed) and the second attempt, in order. */
  readonly statements: readonly string[]
  readonly result: unknown
}

const CASES: readonly Case[] = [
  {
    name: 'consumeOneTime (single-use secret): a retry that finds the row gone answers undefined',
    call: (s) => s.consumeOneTime('d1', 'password-reset'),
    fail: 'DELETE FROM `auth_one_time_tokens`',
    // Attempt 1 found the row; by attempt 2 the other writer had taken it.
    reply: (q, n) => (q.startsWith('SELECT') ? { rows: n === 1 ? [{}] : [] } : { rowsAffected: 1 }),
    statements: ['1: SELECT * FROM', '1: DELETE FROM `auth_one_time_tokens`', '2: SELECT * FROM'],
    result: undefined,
  },
  {
    name: 'consumeInvitation (single use): retried, and decides from the rows it reads again',
    call: (s) => s.consumeInvitation('inv-1'),
    fail: 'DELETE FROM `team_invitations`',
    reply: (q, n) => (q.startsWith('SELECT') ? { rows: n === 1 ? [{}] : [] } : { rowsAffected: 1 }),
    statements: ['1: SELECT * FROM', '1: DELETE FROM `team_invitations`', '2: SELECT * FROM'],
    result: undefined,
  },
  {
    name: 'setUserRoles: every attempt deletes first, then inserts the whole set again',
    call: (s) => s.setUserRoles('7', ['admin', 'editor']),
    fail: 'INSERT INTO `user_roles`',
    reply: () => ({ rowsAffected: 1 }),
    statements: [
      '1: DELETE FROM `user_roles`',
      '1: INSERT INTO `user_roles`',
      '2: DELETE FROM `user_roles`',
      '2: INSERT INTO `user_roles`',
      '2: INSERT INTO `user_roles`',
    ],
    result: undefined,
  },
  {
    name: 'replaceRecoveryCodes: every attempt deletes first, then inserts the whole set again',
    call: (s) => s.replaceRecoveryCodes('7', ['c1', 'c2']),
    fail: 'INSERT INTO `two_factor_recovery_codes`',
    reply: () => ({ rowsAffected: 1 }),
    statements: [
      '1: DELETE FROM `two_factor_recovery_codes`',
      '1: INSERT INTO `two_factor_recovery_codes`',
      '2: DELETE FROM `two_factor_recovery_codes`',
      '2: INSERT INTO `two_factor_recovery_codes`',
      '2: INSERT INTO `two_factor_recovery_codes`',
    ],
    result: undefined,
  },
  {
    name: 'createTeam: the team and its owner are inserted again, together',
    call: (s) =>
      s.createTeam(
        { id: 't1', name: 'T', slug: null, personal: false, createdAt: 1 },
        { teamId: 't1', userId: 'u1', role: 'owner' },
      ),
    fail: 'INSERT INTO `team_members`',
    reply: () => ({ rowsAffected: 1 }),
    statements: [
      '1: INSERT INTO `teams`',
      '1: INSERT INTO `team_members`',
      '2: INSERT INTO `teams`',
      '2: INSERT INTO `team_members`',
    ],
    result: true,
  },
  {
    name: 'putMember (auth#32): a new member is looked up and inserted again, from the start',
    call: (s) => s.putMember({ teamId: 't1', userId: 'u2', role: 'member' }),
    fail: 'INSERT INTO `team_members`',
    reply: (q) => (q.startsWith('SELECT') ? { rows: [] } : { rowsAffected: 1 }),
    statements: [
      '1: SELECT `seq` FROM',
      '1: INSERT INTO `team_members`',
      '2: SELECT `seq` FROM',
      '2: INSERT INTO `team_members`',
    ],
    result: undefined,
  },
  {
    name: 'putMember (auth#32): a role change decides again from the row it locks',
    call: (s) => s.putMember({ teamId: 't1', userId: 'u2', role: 'viewer' }),
    fail: 'UPDATE `team_members` SET',
    // Attempt 1 found the row; by attempt 2 the other writer had removed it: insert instead.
    reply: (q, n) =>
      q.startsWith('SELECT') ? { rows: n === 1 ? [{ seq: 4 }] : [] } : { rowsAffected: 1 },
    statements: [
      '1: SELECT `seq` FROM',
      '1: UPDATE `team_members` SET',
      '2: SELECT `seq` FROM',
      '2: INSERT INTO `team_members`',
    ],
    result: undefined,
  },
  {
    name: 'renameTeamRole: both renames run again and only the second attempt is counted',
    call: (s) => s.renameTeamRole('editor', 'writer'),
    fail: 'UPDATE `team_invitations` SET',
    reply: (q) => ({ rowsAffected: q.startsWith('UPDATE `team_members`') ? 2 : 1 }),
    statements: [
      '1: UPDATE `team_members` SET',
      '1: UPDATE `team_invitations` SET',
      '2: UPDATE `team_members` SET',
      '2: UPDATE `team_invitations` SET',
    ],
    result: 3,
  },
  {
    name: 'counter increment: the rolled-back +1 is applied once, by the retry',
    call: (_, c) => c.increment('login:ip:1', 60_000),
    fail: 'INSERT INTO `auth_counters`',
    reply: (q) => (q.startsWith('SELECT') ? { rows: [{ value: 5 }] } : { rowsAffected: 1 }),
    statements: [
      '1: INSERT INTO `auth_counters`',
      '2: INSERT INTO `auth_counters`',
      '2: SELECT `value` FROM',
    ],
    result: 5,
  },
  {
    name: 'bumpCredentialsEpoch: the rolled-back +1 is applied once, and the read follows it',
    call: async (s) => s.bumpCredentialsEpoch?.('7'),
    fail: 'SELECT `credentials_epoch` FROM',
    reply: (q) =>
      q.startsWith('SELECT') ? { rows: [{ credentials_epoch: 3 }] } : { rowsAffected: 1 },
    statements: [
      '1: UPDATE `users` SET',
      '1: SELECT `credentials_epoch` FROM',
      '2: UPDATE `users` SET',
      '2: SELECT `credentials_epoch` FROM',
    ],
    result: 3,
  },
]

/**
 * Wrap a case's answers so its `fail` statement deadlocks in attempt 1. With `always`, every
 * attempt is answered like attempt 1 (so it reaches that statement again) and deadlocks there.
 */
const failing =
  (c: Case, always = false) =>
  (statement: string, attempt: number): Reply => {
    if (statement.startsWith(c.fail) && (always || attempt === 1)) throw deadlock()
    return c.reply(statement, always ? 1 : attempt)
  }

const stores = (db: MysqlConnectionLike) => ({
  store: mysqlAuthStore(db),
  counters: mysqlCounterStore(db, manualClock(START)),
})

describe('auth#40: the MySQL store retries every transaction a deadlock rolls back', () => {
  it.each(CASES)('$name', async (c) => {
    const { db, log, attempts } = scripted(failing(c))
    const { store, counters } = stores(db)
    expect(await c.call(store, counters)).toEqual(c.result)
    expect(attempts()).toBe(2)
    expect(log).toEqual(c.statements)
  })

  it.each(CASES)('fails closed after four attempts: $name', async (c) => {
    const { db, attempts } = scripted(failing(c, true))
    const { store, counters } = stores(db)
    await expect(c.call(store, counters)).rejects.toMatchObject({ code: 'ER_LOCK_DEADLOCK' })
    expect(attempts()).toBe(4)
  })

  it.each(CASES)(
    'inside an app transaction it runs once and the error goes up: $name',
    async (c) => {
      const { db, attempts } = scripted(failing(c), true)
      const { store, counters } = stores(db)
      await expect(c.call(store, counters)).rejects.toMatchObject({ code: 'ER_LOCK_DEADLOCK' })
      expect(attempts()).toBe(1)
    },
  )

  it('a lock wait timeout (1205) is not retried: thrown at once', async () => {
    const timeout = Object.assign(new Error('Lock wait timeout exceeded'), {
      code: 'ER_LOCK_WAIT_TIMEOUT',
      errno: 1205,
      sqlState: 'HY000',
    })
    const { db, attempts } = scripted((q) => {
      if (q.startsWith('DELETE')) throw timeout
      return { rowsAffected: 1 }
    })
    await expect(mysqlAuthStore(db).setUserRoles('7', ['admin'])).rejects.toBe(timeout)
    expect(attempts()).toBe(1)
  })

  it('putMember (auth#32): a duplicate key (another first insert won) runs once more and updates', async () => {
    const statements: string[] = []
    const { db, attempts } = scripted((q, n) => {
      statements.push(q)
      if (q.startsWith('SELECT')) return { rows: n === 1 ? [] : [{ seq: 9 }] }
      if (q.startsWith('INSERT INTO `team_members`')) throw duplicate()
      return { rowsAffected: 1 }
    })
    await mysqlAuthStore(db).putMember({ teamId: 't1', userId: 'u2', role: 'member' })
    expect(attempts()).toBe(2)
    // The update keeps a stored id and fills only a missing one, and touches the (team, user)
    // row only: never ON DUPLICATE KEY UPDATE, which would update the row of ANY repeated key.
    const update = statements.find((q) => q.startsWith('UPDATE')) ?? ''
    expect(update).toContain('COALESCE(`membership_id`,')
    expect(update).toContain('`team_id` =')
    expect(update).toContain('`user_id` =')
    expect(statements.some((q) => q.includes('ON DUPLICATE KEY'))).toBe(false)
  })

  it('putMember (auth#32): a second duplicate key is not swallowed (fail closed)', async () => {
    const { db, attempts } = scripted((q) => {
      if (q.startsWith('SELECT')) return { rows: [] }
      if (q.startsWith('INSERT')) throw duplicate()
      return { rowsAffected: 1 }
    })
    await expect(
      mysqlAuthStore(db).putMember({ teamId: 't1', userId: 'u2', role: 'member' }),
    ).rejects.toMatchObject({ code: 'ER_DUP_ENTRY' })
    expect(attempts()).toBe(2)
  })

  it('putMember / createTeam (auth#32): without the membership_id column, written again without it', async () => {
    const missing = () =>
      Object.assign(new Error("Unknown column 'membership_id' in 'field list'"), {
        code: 'ER_BAD_FIELD_ERROR',
        errno: 1054,
      })
    const inserts: string[] = []
    const warnings: string[] = []
    const { db } = scripted((q) => {
      if (q.startsWith('SELECT')) return { rows: [] }
      if (q.startsWith('INSERT INTO `team_members`')) {
        inserts.push(q)
        if (q.includes('membership_id')) throw missing()
      }
      return { rowsAffected: 1 }
    })
    const store = mysqlAuthStore(db, { logger: { warn: (m) => warnings.push(m) } })
    await store.putMember({ teamId: 't1', userId: 'u2', role: 'member' })
    expect(
      await store.createTeam(
        { id: 't2', name: 'T', slug: null, personal: false, createdAt: 1 },
        { teamId: 't2', userId: 'u1', role: 'owner' },
      ),
    ).toBe(true)
    expect(inserts.map((q) => q.includes('membership_id'))).toEqual([true, false, true, false])
    expect(warnings).toHaveLength(1)
  })

  it('createTeam: a retry that finds the id taken (the other writer won) answers false', async () => {
    const { db, attempts } = scripted((q, n) => {
      if (q.startsWith('INSERT INTO `team_members`') && n === 1) throw deadlock()
      if (q.startsWith('INSERT INTO `teams`') && n === 2) throw duplicate()
      return { rowsAffected: 1 }
    })
    expect(
      await mysqlAuthStore(db).createTeam(
        { id: 't1', name: 'T', slug: null, personal: false, createdAt: 1 },
        { teamId: 't1', userId: 'u1', role: 'owner' },
      ),
    ).toBe(false)
    expect(attempts()).toBe(2)
  })
})
