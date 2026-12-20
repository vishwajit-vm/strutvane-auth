/**
 * The guards' retry on a conflict: PostgreSQL serialization failures and deadlocks, MySQL/MariaDB
 * deadlocks (auth#38). Real-server proofs: `test/integration/postgres-store.test.ts` and
 * `test/integration/mysql-identity.test.ts`.
 */
import { describe, expect, it } from 'vitest'
import {
  isRetryableConflict,
  retryOnConflict,
  type TransactionalConnection,
  transactionWithRetry,
} from '../../src/engine/store/retry.ts'

const conflict = (code: string) => Object.assign(new Error('could not serialize access'), { code })

/** What mysql2 throws for a deadlock (MySQL 8.4 and MariaDB 11.4 alike). */
const mysqlDeadlock = () =>
  Object.assign(new Error('Deadlock found when trying to get lock; try restarting transaction'), {
    code: 'ER_LOCK_DEADLOCK',
    errno: 1213,
    sqlState: '40001',
    sqlMessage: 'Deadlock found when trying to get lock; try restarting transaction',
  })

/** What mysql2 throws for a lock wait timeout: only the statement is rolled back. */
const mysqlLockWaitTimeout = () =>
  Object.assign(new Error('Lock wait timeout exceeded; try restarting transaction'), {
    code: 'ER_LOCK_WAIT_TIMEOUT',
    errno: 1205,
    sqlState: 'HY000',
  })

/** An error wrapped `depth` times (`new Error('…', { cause })`), like an ORM or service layer. */
function wrapped(error: unknown, depth: number): unknown {
  let current = error
  for (let i = 0; i < depth; i++) current = new Error(`layer ${i}`, { cause: current })
  return current
}

describe('retryOnConflict', () => {
  it('recognises 40001 and 40P01, also wrapped in a cause, and nothing else', () => {
    expect(isRetryableConflict(conflict('40001'))).toBe(true)
    expect(isRetryableConflict(conflict('40P01'))).toBe(true)
    expect(isRetryableConflict(new Error('orm', { cause: conflict('40001') }))).toBe(true)
    expect(isRetryableConflict(conflict('23505'))).toBe(false)
    expect(isRetryableConflict(new Error('plain'))).toBe(false)
    expect(isRetryableConflict('40001')).toBe(false)
    expect(isRetryableConflict(Object.assign(new Error('x'), { code: 40001 }))).toBe(false)
  })

  it('recognises a MySQL/MariaDB deadlock by its code, or by errno and SQLSTATE together', () => {
    expect(isRetryableConflict(mysqlDeadlock())).toBe(true)
    expect(isRetryableConflict(Object.assign(new Error('x'), { code: 'ER_LOCK_DEADLOCK' }))).toBe(
      true,
    )
    expect(
      isRetryableConflict(Object.assign(new Error('x'), { errno: 1213, sqlState: '40001' })),
    ).toBe(true)
    // Half a match is not a deadlock: a number alone could be any other system's errno.
    expect(isRetryableConflict(Object.assign(new Error('x'), { errno: 1213 }))).toBe(false)
    expect(
      isRetryableConflict(Object.assign(new Error('x'), { errno: '1213', sqlState: '40001' })),
    ).toBe(false)
    expect(isRetryableConflict(Object.assign(new Error('x'), { sqlState: '40P01' }))).toBe(false)
  })

  it('never retries a MySQL/MariaDB lock wait timeout (1205): the transaction was not restarted', () => {
    expect(isRetryableConflict(mysqlLockWaitTimeout())).toBe(false)
    expect(isRetryableConflict(wrapped(mysqlLockWaitTimeout(), 2))).toBe(false)
    expect(
      isRetryableConflict(Object.assign(new Error('x'), { errno: 1205, sqlState: '40001' })),
    ).toBe(false)
  })

  it('follows the cause chain five levels deep, no further, and stops on a cycle', () => {
    for (const make of [mysqlDeadlock, () => conflict('40P01')]) {
      expect(isRetryableConflict(wrapped(make(), 1))).toBe(true)
      expect(isRetryableConflict(wrapped(make(), 4))).toBe(true)
      expect(isRetryableConflict(wrapped(make(), 5))).toBe(false)
    }
    const a = new Error('a')
    const b = new Error('b', { cause: a })
    Object.assign(a, { cause: b })
    expect(isRetryableConflict(a)).toBe(false)
    // A conflict anywhere in the first five links counts, even after a non-conflict error.
    expect(
      isRetryableConflict(
        new Error('outer', {
          cause: Object.assign(new Error('x'), { code: '23505', cause: mysqlDeadlock() }),
        }),
      ),
    ).toBe(true)
  })

  it('treats values that are not Error objects as no conflict (fail closed)', () => {
    for (const value of [
      undefined,
      null,
      0,
      1213,
      'ER_LOCK_DEADLOCK',
      '40001',
      Symbol('40001'),
      { code: 'ER_LOCK_DEADLOCK' },
      { code: '40001', errno: 1213, sqlState: '40001' },
      [mysqlDeadlock()],
    ])
      expect(isRetryableConflict(value)).toBe(false)
    // A plain object as the cause of a real error is not followed into either.
    expect(isRetryableConflict(new Error('orm', { cause: { code: 'ER_LOCK_DEADLOCK' } }))).toBe(
      false,
    )
    // Getters that throw are not reached: a non-Error is never read.
    const hostile = {
      get code(): string {
        throw new Error('read')
      },
    }
    expect(isRetryableConflict(hostile)).toBe(false)
    // …and on an Error, a throwing getter means "not a conflict", never an exception.
    const trap = new Error('trap')
    Object.defineProperty(trap, 'code', {
      get() {
        throw new Error('read')
      },
    })
    expect(isRetryableConflict(trap)).toBe(false)
    expect(isRetryableConflict(new Error('outer', { cause: trap }))).toBe(false)
  })

  it('runs the whole attempt again after a conflict and returns its answer', async () => {
    let calls = 0
    const answer = await retryOnConflict(async () => {
      calls++
      if (calls < 3) throw conflict('40001')
      return 'ok'
    })
    expect(answer).toBe('ok')
    expect(calls).toBe(3)
  })

  it('fails closed: after four attempts the conflict is thrown, never swallowed', async () => {
    let calls = 0
    const attempt = retryOnConflict(async () => {
      calls++
      throw conflict('40001')
    })
    await expect(attempt).rejects.toMatchObject({ code: '40001' })
    expect(calls).toBe(4)
  })

  it('retries a MySQL deadlock the same way, and stops at four attempts', async () => {
    let calls = 0
    expect(
      await retryOnConflict(async () => {
        calls++
        if (calls === 1) throw wrapped(mysqlDeadlock(), 1)
        return 'ok'
      }),
    ).toBe('ok')
    expect(calls).toBe(2)
    calls = 0
    await expect(
      retryOnConflict(async () => {
        calls++
        throw mysqlDeadlock()
      }),
    ).rejects.toMatchObject({ errno: 1213 })
    expect(calls).toBe(4)
  })

  it('never retries a lock wait timeout or a thrown non-Error', async () => {
    for (const thrown of [mysqlLockWaitTimeout(), { code: 'ER_LOCK_DEADLOCK' }, '40001']) {
      let calls = 0
      await expect(
        retryOnConflict(async () => {
          calls++
          throw thrown
        }),
      ).rejects.toBe(thrown)
      expect(calls).toBe(1)
    }
  })

  it('never retries any other error', async () => {
    let calls = 0
    await expect(
      retryOnConflict(async () => {
        calls++
        throw conflict('23505')
      }),
    ).rejects.toMatchObject({ code: '23505' })
    expect(calls).toBe(1)
  })
})

/** A connection that records each transaction it opens and closes, and fails the first ones. */
function fakeConnection(failures: readonly unknown[], inTransaction = false) {
  const log: string[] = []
  let n = 0
  const db: TransactionalConnection = {
    inTransaction: () => inTransaction,
    async transaction<T>(fn: () => Promise<T>): Promise<T> {
      const attempt = ++n
      log.push(`begin ${attempt}`)
      try {
        const failure = failures[attempt - 1]
        if (failure !== undefined) throw failure
        const result = await fn()
        log.push(`commit ${attempt}`)
        return result
      } catch (error) {
        log.push(`rollback ${attempt}`)
        throw error
      } finally {
        log.push(`release ${attempt}`)
      }
    },
  }
  return { db, log }
}

describe('transactionWithRetry', () => {
  it('owns its transaction: a deadlock victim runs again as a new transaction, each one released', async () => {
    const { db, log } = fakeConnection([mysqlDeadlock(), mysqlDeadlock()])
    let work = 0
    expect(
      await transactionWithRetry(db, async () => {
        work++
        return 'ok'
      }),
    ).toBe('ok')
    expect(work).toBe(1)
    expect(log).toEqual([
      'begin 1',
      'rollback 1',
      'release 1',
      'begin 2',
      'rollback 2',
      'release 2',
      'begin 3',
      'commit 3',
      'release 3',
    ])
  })

  it('fails closed after four attempts; every connection was released', async () => {
    const failures = Array.from({ length: 4 }, () => mysqlDeadlock())
    const { db, log } = fakeConnection(failures)
    await expect(transactionWithRetry(db, async () => 'never')).rejects.toBe(failures[3])
    expect(log.filter((l) => l.startsWith('release'))).toHaveLength(4)
    expect(log.filter((l) => l.startsWith('commit'))).toHaveLength(0)
  })

  it('inside an app transaction it runs once and never retries (the outer one is already gone)', async () => {
    const deadlock = mysqlDeadlock()
    const { db, log } = fakeConnection([deadlock], true)
    await expect(transactionWithRetry(db, async () => 'never')).rejects.toBe(deadlock)
    expect(log).toEqual(['begin 1', 'rollback 1', 'release 1'])
    // …and with no conflict it simply joins (one savepoint), as before.
    const ok = fakeConnection([], true)
    expect(await transactionWithRetry(ok.db, async () => 'ok')).toBe('ok')
    expect(ok.log).toEqual(['begin 1', 'commit 1', 'release 1'])
  })

  it('a guard decision is not an error: it is returned as is, never retried', async () => {
    const { db, log } = fakeConnection([])
    expect(await transactionWithRetry(db, async () => 'last-admin' as const)).toBe('last-admin')
    expect(log).toEqual(['begin 1', 'commit 1', 'release 1'])
  })
})
