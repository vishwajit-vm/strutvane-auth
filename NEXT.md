# fix/0.5.6-mysql-retry: @strutvane/auth 0.5.6 (2026-12-20)

Fixes auth#38 (found in the review of 0.5.5, auth#37): the MySQL/MariaDB guarded transactions
(last owner, last way to sign in) did not retry when InnoDB picked them as a deadlock victim, so the
losing request answered 500 (fail closed: nothing changed; availability only).

## Done

- **Classifier** (`src/engine/store/retry.ts` `isRetryableConflict`): PostgreSQL `40001`/`40P01`
  (as before) plus mysql2's `ER_LOCK_DEADLOCK`, or `errno 1213` together with SQLSTATE `40001`.
  Cause chain up to five levels, cycles end there, only `Error` objects count, a throwing getter
  means "not a conflict" (the caller still gets the original error).
- **Decision: `ER_LOCK_WAIT_TIMEOUT` (1205) is NOT retried.** InnoDB's default
  (`innodb_rollback_on_timeout=OFF`) rolls back only the waiting statement, not the transaction:
  the server does not ask for a restart. The other writer has held the lock for
  `innodb_lock_wait_timeout` (50 s default), so a retry would most likely wait that long again,
  up to 4×. It is thrown at once; the framework's `transaction()` rolls back; nothing changes.
- **Decision: retry only when the guard owns its transaction.** New `transactionWithRetry(db, work)`:
  if `db.inTransaction()` it runs once (a savepoint) and never retries, because a deadlock has
  already rolled back the WHOLE outer transaction; a repeat would run outside any transaction,
  without the guard's locks. Otherwise `retryOnConflict(() => db.transaction(work))` (4 attempts,
  short jittered pause). The framework's `transaction()` rolls back and releases the connection on
  every path. `MysqlConnectionLike` now also picks `inTransaction` (internal type; the framework
  `Connection` has it in 0.5.6).
- **MySQL store**: `changeRole` (`changeMemberRole`, `removeMemberWithTokens`) and
  `deletePasskeyKeepingSignIn` run in `transactionWithRetry`. PostgreSQL unchanged.
- **TSDoc**: the store port's rules and the three guard methods say: call them outside an app
  transaction (a retry can't help inside one).
- **Tests**: `test/engine/retry.test.ts` (MySQL codes, half matches, 1205, cause depth 1/4/5,
  cycles, non-Error values, throwing getters, `transactionWithRetry` owning vs nested, release on
  every attempt, fail closed after 4). `test/integration/mysql-identity.test.ts` on MySQL 8.4 and
  MariaDB 11.4: a forced deadlock (a heavier raw transaction holds the row the guard needs next,
  then asks for the row the guard holds; InnoDB rolls the guard back) for the last-owner guard and
  the passkey guard, each with the other writer rolling back (guard → `'ok'`) and committing
  (guard → refusal from the new rows); 2 attempts counted; a one-connection pool (a leaked
  connection would hang the retry); never zero owners / zero passkeys. Plus: inside an app
  transaction the deadlocked guard runs once, the app transaction is rolled back, nothing changes,
  and the pool's one connection is usable afterwards.
- `test/error-codes-source.test.ts`: `engine/store/retry.ts:ER_LOCK_DEADLOCK` allow-listed (mysql2's
  code, not ours).
- Changeset (patch) → 0.5.6: CHANGELOG, package.json, lockfile lines 3/9. CLAUDE.md status line.

## Review round (2026-12-21, security review of PR #39 at c5ba049: approve with follow-ups)

- Inside an app transaction a MySQL deadlock surfaces today as `ER_SP_DOES_NOT_EXIST` (1305) from
  the framework's savepoint rollback, not 1213 (framework#65). The integration test now asserts the
  surfaced code (1305 pinned with a comment linking framework#65; 1213 accepted too, so it keeps
  passing once the framework is fixed) and that no partial write was committed (the app's own
  update and the guard's change both absent).
- `retry.ts` module notes, `ports/store.ts` rules and the CHANGELOG: the app must stop writing in
  its transaction after a guard error and retry the whole transaction on 1213 or 1305 (until
  framework#65); "the MySQL store runs it once"; the PostgreSQL store may retry inside an app
  savepoint (safe: PostgreSQL rolls back to the savepoint and keeps the outer transaction); open
  transactions with `db.transaction()`, never a raw `BEGIN` under `db.session()` (`inTransaction()`
  would not see it).
- Re-run (slot runner, once): `test/engine/retry.test.ts` + `test/error-codes-source.test.ts`
  21 passed, `tsc` clean; `npm run test:integration` 8 files, 168 passed (MySQL 8.4 and MariaDB
  11.4 both surfaced an allowed code). No containers left. The full gate was not re-run here (the
  coordinator runs it 3x).

## Open / follow-ups

- Other MySQL transactions (`take` for single-use secrets, `createTeam`, …) can also be deadlock
  victims; they are not guards, they fail closed with a 500 and change nothing. Not wrapped here
  (scope of #38); a follow-up issue can decide.
- The PostgreSQL store does not check for an enclosing app transaction (its client is its own);
  the TSDoc rule covers it.

## How to verify

`npm ci && npm run ci`, then `npm run test:integration` (Docker: PostgreSQL 18, MySQL 8.4,
MariaDB 11.4).

## Results (2026-12-21, agent-reported)

Once each, through the slot runner, on the version commit (0.5.6):

- Gate (`npm ci` + `npm run ci`): 75 files, 1,367 tests passed (1,357 before + 10), type tests
  clean, coverage 95.07 / 90.92 / 95.83 / 96.57 (stmts / branches / funcs / lines), build OK.
- Integration (`npm run test:integration`; PostgreSQL 18, MySQL 8.4, MariaDB 11.4): 8 files,
  168 passed (162 before + 6 new: 3 tests × 2 engines). No containers left.
- Mutation check: with the MySQL guards put back on a plain `db.transaction` (no retry), the 4
  deadlock-victim tests fail on both engines with `ER_LOCK_DEADLOCK` (errno 1213); restored after.
- Lesson: the first runs of the new tests failed at setup, not in the code: `INNODB_TRX` is only
  refreshed when it was last read more than 0.1 s ago, so polling it every 20 ms kept returning
  the stale first snapshot. The tests now poll every 250 ms (comment in the test).
