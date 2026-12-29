# fix/membership-token-id-32: bind team tokens to a per-membership id (2026-12-29)

Closes auth#32 (hardening follow-up to 0.5.3 / PR #31). Branch from `origin/main` 103703d.
Worktree: `packages/_work/auth-32`. PR opened as DRAFT (existing bound tokens stop acting in
their team: a behaviour change for existing apps, see "Decisions to confirm").

## Done

- Migration `migrations/2026_12_29_000001_add_membership_id_columns.ts` (listed in
  `src/migrations.ts`): `team_members.membership_id` string(36) nullable UNIQUE,
  `personal_access_tokens.team_membership_id` string(36) nullable. Schema builder only (no data
  step exists in the framework's migrations), so no backfill there.
- `src/engine/store/membership-id.ts`: `newMembershipId()` (`crypto.randomUUID()`, v4),
  `membershipIdOf()` (canonical lowercase UUID or null), `isMissingMembershipColumn()`,
  `withMembershipColumn()` (write with the column; on "missing column" warn once and write
  without), `membershipIdMissingWarning()`.
- Port (`ports/store.ts`): `MemberRecord.membershipId`, `TokenRecord.teamMembershipId`, optional
  `AuthStore.ensureMembershipId(teamId, userId)`; `seq` / `teamMemberSeq` deprecated (never
  written or compared).
- Stores (memory, SQLite, PostgreSQL, MySQL/MariaDB): id made on every insert (`createTeam` owner,
  `putMember`), kept on update, a NULL filled by `putMember` (COALESCE) and `ensureMembershipId`
  (atomic, concurrent callers read the one stored id); bound tokens write `team_membership_id`,
  no longer `team_member_seq`. MySQL `putMember`: `SELECT … FOR UPDATE` then UPDATE or INSERT in
  `transactionWithRetry`, a duplicate key runs once more (READ COMMITTED race), never
  `ON DUPLICATE KEY UPDATE` (the id is a second unique key).
- Engine: `system.createToken` binds to the membership id (ensures one; `membership_id_missing`
  for a store that cannot make one; `not_member` if the membership vanished); `native.ts`
  `tokenTeam` compares the id; legacy tokens (no id) are refused in their team and get no
  platform roles. `teams.members` returns team/user/role only.
- Admin: `token_team_migration` message names the new columns; mapped from a missing membership
  column and from `membership_id_missing`.
- Docs: README API tokens paragraph + upgrade note, CLAUDE.md status line, minor changeset.
- Private findings file: entry "2026-12-29 auth #32" (hub, git-excluded).

## Tests

- `test/membership-token-id.test.ts`: memory/SQLite/PGlite through the native engine: binding
  records the id; removed behind the engine and re-added (token kept) → refused; team A token in
  team B → refused; row re-created with the SAME seq → refused; token row moved to another team →
  refused; legacy seq-only token → refused, no roles; pre-migration membership gets an id on first
  bind; concurrent ensure; role-change upsert fills a NULL id; unique index refuses a repeat;
  custom store without ensure → `membership_id_missing`; un-migrated schema (SQLite, PG).
- `test/engine/membership-id.test.ts`: module unit + fuzz (100k ids distinct, reader fuzz).
- `test/engine/membership-id-collision.test.ts`: forced repeated ids (vi.mock) on 3 stores: put /
  createTeam / ensure refused, other rows untouched; role change still works.
- Store contract: id kept through role changes, new after re-add (both removal paths), caller
  cannot choose it, ensure semantics; token round-trip of `teamMembershipId`.
- `test/engine/mysql-retry.test.ts`: two putMember retry cases + duplicate-key re-run, second
  duplicate not swallowed, un-migrated fallback for putMember/createTeam.
- `test/integration/mysql-identity.test.ts` (MySQL 8.4 + MariaDB 11.4): forced collision, same-seq
  re-creation, parallel ensure on 6 connections, parallel first inserts.
- `test/integration/postgres-store.test.ts` (real PostgreSQL 18): parallel ensure on 2 instances (8 connections),
  parallel first inserts of one member (one row, one id, kept by role changes).
- Security review (security-reviewer agent, 2026-12-29, on the uncommitted diff): no critical,
  high or medium. Fixed: real-Postgres race tests (L1), MySQL `createTeam` reports a repeated
  membership id as an error instead of "taken" (L2), MySQL `ensureMembershipId` in the retry
  helper (L3), an unusable stored id answers `membership_id_missing`, not `not_member` (I4).
  Accepted: existing team tokens refused at once (I5, the decision below); `system.listMembers`
  (server-side API) still returns the full record (I6; not a credential).
- Mutation check (local, not committed): making `tokenTeam` ignore the id fails 9 tests in
  `membership-token-id.test.ts`.

## Results

- Local gate `npm run ci` at c986931 (lane-b lock, capped), 3× in a row, all exit 0
  (2026-12-30 02:06–02:29 IST): 94 files, **1,700 passed / 2 skipped** each run; coverage
  94.81 / 90.07 / 96.26 / 96.3. *(agent-reported)*
- Integration (Docker, 2026-12-29 23:26 IST, at the first commit's tree): full suite **204/204**.
  At c986931 the changed `postgres-store.test.ts` alone: 35/35. *(agent-reported)*
- PR #54 CI at c986931: integration, package-check, repeat 3×, security, verify ubuntu/windows
  (Node 24 and 26) pass; macOS (Node 24, 26) queued for lack of GitHub runners at 02:30 IST.
- CI failure fixed on the way: the first run's real-Postgres race test opened 4 new pools per
  test and hit PostgreSQL's connection limit (53300); now two shared pools (c986931).

## Next / how to verify

- `npm ci && npm run ci` (3× green), `npm run test:integration` (Docker).
- Coordinator: confirm the decisions in the PR body, then mark ready; release as a minor
  (auth 0.6.0) after `release/0.5.8` (PR #48), or rebase onto it.
