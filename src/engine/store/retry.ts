/**
 * Retrying a guard transaction the database aborted as a serialization conflict.
 *
 * Why: the stores' guards (last owner, last way to sign in) lock the rows they decide from. Under
 * READ COMMITTED (PostgreSQL's default) a waiting transaction then simply sees the newer rows.
 * Under REPEATABLE READ or SERIALIZABLE, PostgreSQL instead aborts it with SQLSTATE `40001`
 * ("could not serialize access due to concurrent update/delete"), and any engine can pick a
 * deadlock victim (`40P01`). The transaction changed nothing and re-reads everything it decides
 * from, so running it again is safe; after a few attempts the error is thrown (fail closed: the
 * caller gets an error, never a guard that was skipped).
 *
 * @module
 */

/** PostgreSQL: serialization failure, deadlock detected. */
const RETRYABLE = new Set(['40001', '40P01'])

/** Attempts in total (the first one plus retries). */
const ATTEMPTS = 4

/**
 * Is this a conflict the database asks the client to retry? The error and its `cause` chain are
 * checked (drivers and the framework's ORM wrap errors).
 *
 * @example
 * isRetryableConflict(Object.assign(new Error('could not serialize access'), { code: '40001' })) // true
 */
export function isRetryableConflict(error: unknown): boolean {
  let current: unknown = error
  for (let depth = 0; depth < 5 && current instanceof Error; depth++) {
    const { code } = current as { readonly code?: unknown }
    if (typeof code === 'string' && RETRYABLE.has(code)) return true
    current = (current as { readonly cause?: unknown }).cause
  }
  return false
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
