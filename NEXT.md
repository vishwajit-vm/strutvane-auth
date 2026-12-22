# fix/mysql-retry-40: MySQL/MariaDB store retries every deadlock victim (2026-12-23)

Closes auth#40, the follow-up to auth#38 / PR #39 (0.5.6, which retried the two guards).

## Done

- **Every `db.transaction` in `src/engine/store/mysql.ts` now runs in `transactionWithRetry`**
  (the #39 helper, unchanged: 4 attempts, short jittered pause, `ER_LOCK_DEADLOCK` 1213 only, never
  1205, never inside an app transaction):
  - `take` (used by `consumeOneTime` and `consumeInvitation`): `SELECT … FOR UPDATE` + `DELETE`;
  - `setUserRoles`, `replaceRecoveryCodes`: delete, then insert the given set;
  - `createTeam`: team + owner rows; a retry that hits a taken key still answers `false`;
  - `renameTeamRole`: both `UPDATE`s, counted on the successful attempt only;
  - `mysqlCounterStore().increment`: `INSERT … ON DUPLICATE KEY UPDATE` + read.
- **Why each is safe to restart** (module notes of `mysql.ts`): no side effect before commit (no
  event, log or mail inside), and every decision comes from the arguments or rows read inside the
  attempt; a deadlock rolls back the whole attempt, so nothing is applied twice.
- `createFirstAdmin` (`src/first-admin.ts`, not a store) is deliberately NOT retried; a comment
  says why (one-off seeder run, serialised by its guard row; a deadlock changes nothing).
- Docs: `retry.ts` module note, `ports/store.ts` rules, CLAUDE.md status, changeset (patch).
- **Tests:**
  - `test/engine/mysql-retry.test.ts` (unit, scripted connection): per transaction, a deadlock on
    a later statement of attempt 1 → attempt 2 re-runs every statement from the start and the
    result comes from attempt 2; fail closed after 4; runs once inside an app transaction; 1205
    not retried; `createTeam` retry hitting a duplicate → `false`.
  - `test/integration/mysql-identity.test.ts` (MySQL 8.4 + MariaDB 11.4): one forced-deadlock test
    per transaction (`forcedDeadlock` helper on top of #39's `heavyTransaction`,
    `waitForLockWait`, `openSingle`, `counting`), each with the other writer ending in ROLLBACK and
    in COMMIT, asserting 2 attempts and the state the retry decided from. Single-row transactions
    (`take`, counter) get their cycle from an S lock the other writer upgrades to X behind the
    store's queued X request (the classic InnoDB lock-upgrade deadlock); the multi-statement ones
    from a row the store holds plus one the other writer holds.

## Results (this session, 2026-12-23)

- `biome check .` and `tsc --noEmit`: clean.
- Gate run 1 (`npm run ci`, 02:34 IST): 1,383 passed, 7 failed, all in files this branch does not
  touch and all load-induced (6 × "Test timed out in 30000/90000ms", 1 `expect.poll` timeout in
  `app-database.test.ts`); CPU was at 100% with ~48 node processes from other agents' gates. The
  new `test/engine/mysql-retry.test.ts` passed in it. Not yet green: re-run on a quiet machine.
- The first commit is therefore labelled `wip:`; the PR's CI is the first clean run.

## Not verified locally

- Docker Desktop on this laptop answered 500 / timed out during the whole session, so the new
  integration tests have NOT been run locally: the PR's CI `integration` job is their first run.
  If one of them fails there, the most likely cause is the deadlock shape (which row is locked
  first, or the S→X upgrade for `take` / counter), not the retry wiring, which the unit suite
  proves.

## Next

- CI green on the PR (verify on Linux/Windows/macOS and `integration`), coordinator gate 3×, merge.
