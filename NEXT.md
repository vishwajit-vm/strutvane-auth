# fix/mysql-retry-40: MySQL/MariaDB store retries every deadlock victim (2026-12-23, finished 2026-12-28)

Closes auth#40, the follow-up to auth#38 / PR #39 (0.5.6, which retried the two guards).

## Done

- **Every `db.transaction` in `src/engine/store/mysql.ts` now runs in `transactionWithRetry`**
  (the #39 helper, unchanged: 4 attempts, short jittered pause, `ER_LOCK_DEADLOCK` 1213 only, never
  1205, never inside an app transaction):
  - `take` (used by `consumeOneTime` and `consumeInvitation`): `SELECT … FOR UPDATE` + `DELETE`;
  - `setUserRoles`, `replaceRecoveryCodes`: delete, then insert the given set;
  - `createTeam`: team + owner rows; a retry that hits a taken key still answers `false`;
  - `renameTeamRole`: both `UPDATE`s, counted on the successful attempt only;
  - `mysqlCounterStore().increment`: `INSERT … ON DUPLICATE KEY UPDATE` + read;
  - `bumpCredentialsEpoch` (added on main in 0.5.7, wrapped after merging main on 2026-12-28):
    `UPDATE` (+1) + read. It holds one row lock, so on its own it never closes a lock cycle (shown
    on the real servers, below); it runs in the helper anyway so every MySQL store transaction
    follows one rule.
- **Why each is safe to restart** (module notes of `mysql.ts`): no side effect before commit (no
  event, log or mail inside), and every decision comes from the arguments or rows read inside the
  attempt; a deadlock rolls back the whole attempt, so nothing is applied twice.
- `createFirstAdmin` (`src/first-admin.ts`, not a store) is deliberately NOT retried; a comment
  says why (one-off seeder run, serialised by its guard row; a deadlock changes nothing).
- Docs: `retry.ts` module note, `ports/store.ts` rules, CLAUDE.md status, changeset (patch).
- **Tests:**
  - `test/engine/mysql-retry.test.ts` (unit, scripted connection): per transaction (now 8 cases
    including `bumpCredentialsEpoch`), a deadlock on a later statement of attempt 1 → attempt 2
    re-runs every statement from the start and the result comes from attempt 2; fail closed after
    4; runs once inside an app transaction; 1205 not retried; `createTeam` retry hitting a
    duplicate → `false`.
  - `test/integration/mysql-identity.test.ts` (MySQL 8.4 + MariaDB 11.4): one forced-deadlock test
    per multi-lock transaction (`forcedDeadlock` on top of #39's `heavyTransaction`,
    `waitForLockWait`, `openSingle`, `counting`), each with the other writer ending in ROLLBACK and
    in COMMIT, asserting 2 attempts and the state the retry decided from.
  - `bumpCredentialsEpoch` has no forced-deadlock test: the first attempt at one (the other writer
    holds a shared lock, the store waits for the exclusive one, the other writer upgrades) ran
    once with no deadlock on both servers (2026-12-28 integration run: `attempts` was 1). Its
    integration test now asserts that (1 attempt, the bump lands on what the other writer left)
    and that 12 parallel bumps on 6 connections each read a distinct epoch.

## Merge of origin/main (2026-12-28, main at 2ca1122 = auth 0.5.7)

- Conflicts: `CLAUDE.md` (kept this branch's #40 sentence and main's two new bullets: auth kits,
  credentials epoch) and `NEXT.md` (this file, rewritten). Everything else merged cleanly.

## Results

- 2026-12-23 (before the merge): see PR #41 history; local gates were load-killed, CI green.
- 2026-12-28 gate, first round (before the epoch test fix): `npm run ci` 3× green, 1,639 passed /
  2 skipped each; integration 190 passed, 2 failed (the first epoch test, both engines: no
  deadlock, `attempts` 1 instead of 2). Test rewritten as above.
- 2026-12-28 gate, second round (final tree): integration 192/192 passed (all auth#40 tests on both engines); `npm run ci` green, green, then one load timeout in `test/app-database.test.ts` (untouched; 14/14 when run alone).
- 2026-12-29 00:01–00:16 IST, on c69d453 (the committed final tree): `npm run ci` 3× in a row
  green, 91 files, 1,639 passed / 2 skipped each *(agent-reported)*. Integration on the same tree:
  the 192/192 run above.

## Next

- Coordinator gate 3× and PR CI, then merge (auth releases on merge to `main`).
