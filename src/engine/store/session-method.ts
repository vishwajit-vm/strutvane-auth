/**
 * Reading a session row's `method` (auth#36), shared by every store.
 *
 * Why not fail closed like `state`: the method only says how the user signed in (the sessions
 * list, `state()`); nothing grants anything because of it. A value this version does not know is
 * almost always one a NEWER auth wrote (RFC-0025 plans `'social'`) before the app rolled back.
 * Throwing would make every such session fail to load, i.e. sign everyone out with a 500. So an
 * unknown value reads as `'unknown'`, which no code treats as any known method, and the store
 * logs one warning per distinct value through the logger it was given, never `console`.
 *
 * @module
 */
import type { AuthLogger, LoginMethod, SessionMethod } from '../ports/events.ts'
import type { SessionRecord } from '../ports/store.ts'

/** The methods this version writes and reads back as themselves. */
const KNOWN: readonly LoginMethod[] = ['password', 'email-link', 'passkey']

/**
 * At most this many distinct unknown values are remembered (and warned about) per store: a table
 * full of junk values must not grow memory or flood the log.
 */
const MAX_WARNED = 32

/** Reads a stored `method`, warning once per unknown value. One per store instance. */
export type SessionMethodReader = (value: unknown) => SessionMethod

/**
 * The value as it may appear in a log line: printable ASCII only, at most 40 characters. It is
 * not a secret (a method name), but it is database content, so it is kept short and inert.
 */
function loggable(value: unknown): string {
  const text = typeof value === 'string' ? value : `(${typeof value})`
  return text.replace(/[^\x20-\x7e]/g, '?').slice(0, 40)
}

/**
 * A reader for one store. `store` names it in the warning (`sqlite`, `postgres`, …).
 *
 * @example
 * ```ts
 * const methodOf = sessionMethodReader('sqlite', options.logger)
 * methodOf('password') // 'password'
 * methodOf('social')   // 'unknown' (and one warning)
 * ```
 */
export function sessionMethodReader(
  store: string,
  logger: AuthLogger | undefined,
): SessionMethodReader {
  const warned = new Set<string>()
  return (value) => {
    const known = KNOWN.find((m) => m === value)
    if (known !== undefined) return known
    const shown = loggable(value)
    if (!warned.has(shown) && warned.size < MAX_WARNED) {
      warned.add(shown)
      try {
        logger?.warn(
          "auth: a session has a sign-in method this version does not know; it reads as 'unknown' (written by a newer @strutvane/auth? upgrade to read it as itself)",
          { store, column: 'auth_sessions.method', value: shown },
        )
      } catch {
        // A broken logger must not break reading sessions.
      }
    }
    return 'unknown'
  }
}

/**
 * The `method` fields of a session read from a row: the method, plus the stored text when this
 * version does not know it (`storedMethod`, so copies of the session write it back unchanged).
 *
 * @example
 * sessionMethodFields(methodOf, 'social') // { method: 'unknown', storedMethod: 'social' }
 */
export function sessionMethodFields(
  read: SessionMethodReader,
  value: unknown,
): Pick<SessionRecord, 'method' | 'storedMethod'> {
  const method = read(value)
  return method === 'unknown' && typeof value === 'string' && value !== 'unknown'
    ? { method, storedMethod: value }
    : { method }
}

/**
 * The text a store writes for a session's method: the stored value a newer auth wrote when this
 * version read it as `'unknown'` (auth#36), else the method itself.
 *
 * @example
 * methodToStore({ ...session, method: 'unknown', storedMethod: 'social' }) // 'social'
 */
export function methodToStore(session: Pick<SessionRecord, 'method' | 'storedMethod'>): string {
  return session.method === 'unknown' && session.storedMethod !== undefined
    ? session.storedMethod
    : session.method
}
