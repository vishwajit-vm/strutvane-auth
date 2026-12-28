/**
 * Retrying a guard transaction the database aborted as a conflict.
 *
 * The MySQL/MariaDB store runs every one of its transactions through {@link transactionWithRetry},
 * not only the guards (auth#40): single-use secrets, role and recovery-code replacement, team
 * creation, role renames, the credentials epoch and counters. The same rules below apply to each of them.
 *
 * Why: the stores' guards (last owner, last way to sign in) lock the rows they decide from. Under
 * READ COMMITTED (PostgreSQL's default) a waiting transaction then simply sees the newer rows.
 * Under REPEATABLE READ or SERIALIZABLE, PostgreSQL instead aborts it with SQLSTATE `40001`
 * ("could not serialize access due to concurrent update/delete"), and any engine can pick a
 * deadlock victim: PostgreSQL `40P01`, MySQL and MariaDB `ER_LOCK_DEADLOCK` (errno 1213,
 * SQLSTATE `40001`; auth#38). The transaction changed nothing and re-reads everything it decides
 * from, so running it again is safe; after a few attempts the error is thrown (fail closed: the
 * caller gets an error, never a guard that was skipped).
 *
 * **What is retried, and what is not:**
 * - retried: only errors after which the WHOLE transaction is gone, so a new attempt starts from
 *   nothing. PostgreSQL aborts the whole transaction on `40001`/`40P01`; InnoDB rolls the whole
 *   transaction back on a deadlock (1213), on MySQL and MariaDB alike.
 * - not retried: MySQL/MariaDB `ER_LOCK_WAIT_TIMEOUT` (errno 1205). By default
 *   (`innodb_rollback_on_timeout=OFF`) InnoDB rolls back only the statement that waited, and the
 *   transaction stays open: the server does not ask for a restart. It also means another
 *   transaction has held the lock for `innodb_lock_wait_timeout` (50 s by default), so a retry would
 *   most likely wait that long again, up to four times, while the request hangs. It is thrown at
 *   once; the transaction is rolled back by the caller's `transaction()`, nothing is changed.
 * - not retried: anything else (constraint violations, lost connections, timeouts), and any value
 *   that is not an `Error` (fail closed: an unknown failure is never repeated).
 *
 * **Never inside the caller's own transaction.** A retry only helps when the guard owns the whole
 * transaction. Inside an outer (app) transaction a MySQL/MariaDB deadlock has already rolled the
 * OUTER transaction back, so the guard's savepoint is gone and a repeat would run outside any
 * transaction, without the locks the guard decides under. {@link transactionWithRetry} therefore
 * runs once, without retrying, when the connection is already inside a transaction, and the error
 * goes up. Call the guards outside an app transaction. An app that does call one inside its own
 * transaction must:
 * - stop at the guard's error: never keep writing in that transaction (on MySQL/MariaDB it is
 *   already gone, so later statements would run in autocommit mode);
 * - retry its WHOLE transaction on either `ER_LOCK_DEADLOCK` (1213) or, until framework#65 is fixed,
 *   `ER_SP_DOES_NOT_EXIST` (1305): today the framework's savepoint rollback fails after the
 *   deadlock and that error is the one that surfaces
 *   (https://github.com/vishwajit-vm/strutvane-framework/issues/65).
 *
 * Open transactions with the connection's `transaction()`, never with a raw `BEGIN` (for example
 * inside `db.session()`): `inTransaction()` only knows about transactions `transaction()` opened,
 * so a guard under a raw `BEGIN` would believe it owns its transaction and retry outside it.
 *
 * @module
 */

/** PostgreSQL SQLSTATEs (the driver's `code`): serialization failure, deadlock detected. */
const POSTGRES_RETRYABLE = new Set(['40001', '40P01'])

/** MySQL/MariaDB (mysql2's `code`, `errno`, `sqlState`): a deadlock, whole transaction rolled back. */
const MYSQL_DEADLOCK = { code: 'ER_LOCK_DEADLOCK', errno: 1213, sqlState: '40001' } as const

/** Attempts in total (the first one plus retries). */
const ATTEMPTS = 4

/** How far down a `cause` chain to look (drivers and the framework's ORM wrap errors). */
const MAX_DEPTH = 5

/** One error (not its causes): does the database ask for the whole transaction to be retried? */
function isConflict(error: Error): boolean {
  const code: unknown = Reflect.get(error, 'code')
  if (typeof code === 'string' && POSTGRES_RETRYABLE.has(code)) return true
  if (code === MYSQL_DEADLOCK.code) return true
  // Some MySQL-family clients set only the number and SQLSTATE: both must match.
  return (
    Reflect.get(error, 'errno') === MYSQL_DEADLOCK.errno &&
    Reflect.get(error, 'sqlState') === MYSQL_DEADLOCK.sqlState
  )
}

/**
 * Is this a conflict the database asks the client to retry? The error and its `cause` chain are
 * checked (at most five levels; a cycle ends there). Only `Error` objects count: a thrown string
 * or plain object is never treated as a conflict.
 *
 * @example
 * isRetryableConflict(Object.assign(new Error('could not serialize access'), { code: '40001' })) // true
 * isRetryableConflict(Object.assign(new Error('Deadlock found'), { code: 'ER_LOCK_DEADLOCK' })) // true
 * isRetryableConflict(Object.assign(new Error('Lock wait timeout'), { errno: 1205 })) // false
 */
export function isRetryableConflict(error: unknown): boolean {
  try {
    let current: unknown = error
    for (let depth = 0; depth < MAX_DEPTH && current instanceof Error; depth++) {
      if (isConflict(current)) return true
      current = current.cause
    }
    return false
  } catch {
    // A property getter that throws: not a driver error we know, so not retried (fail closed),
    // and the caller still gets the original error, not this one.
    return false
  }
}

/**
 * Run `attempt` (one whole transaction), again while it fails with a retryable conflict.
 *
 * @example
 * ```ts
 * const outcome = await retryOnConflict(() => db.transaction(async (tx) => guardedChange(tx)))
 * ```
 */
export async function retryOnConflict<T>(attempt: () => Promise<T>): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await attempt()
    } catch (error) {
      if (i >= ATTEMPTS || !isRetryableConflict(error)) throw error
      // A short, growing, jittered pause, so two retrying writers do not collide again at once.
      await new Promise((resolve) => setTimeout(resolve, i * 10 + Math.floor(Math.random() * 10)))
    }
  }
}

/** The part of a framework `Connection` {@link transactionWithRetry} needs. */
export interface TransactionalConnection {
  /** Is the current async call chain already inside a transaction on this connection? */
  inTransaction(): boolean
  /** Run `fn` in one transaction (a savepoint when one is open); roll back when it rejects. */
  transaction<T>(fn: () => Promise<T>): Promise<T>
}

/**
 * Run `work` as its own transaction on `db`, retrying the whole transaction on a conflict
 * ({@link retryOnConflict}); the connection's `transaction()` rolls back and releases the
 * connection on every path, so each attempt starts on a clean one. Inside an already open
 * transaction it runs once (a savepoint) and never retries: see the module notes.
 *
 * @example
 * ```ts
 * const outcome = await transactionWithRetry(connection, async () => decideFromLockedRows())
 * ```
 */
export function transactionWithRetry<T>(
  db: TransactionalConnection,
  work: () => Promise<T>,
): Promise<T> {
  if (db.inTransaction()) return db.transaction(work)
  return retryOnConflict(() => db.transaction(work))
}
