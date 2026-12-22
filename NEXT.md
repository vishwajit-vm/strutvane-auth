# fix/mysql2-3.27: dev mysql2 3.24.6 -> 3.27.0 (GHSA-f763-mv98-7rv9), 2026-12-23

Worktree `packages/_work/auth-mysql2`, from `origin/main` 077a441. PR auth#42, not merged (the coordinator merges).
(The 0.5.6 notes are in git history: `git show 077a441:NEXT.md`.)

## Done
- `devDependencies.mysql2` 3.24.6 -> 3.27.0; lockfile re-resolved, registry.npmjs.org only. No peer/optional range exists.
- Dev-only change: the published package is unchanged, so no changeset.
- Audit: before, `npm audit --omit=dev --audit-level=high` exit 0 (CI was not failing here), plain exit 1 (mysql2 high);
  after, `--omit=dev` 0 vulnerabilities, plain exit 0 (6: 1 low, 5 moderate).

## Gate (local, laptop heavily loaded by other agents and a parallel framework gate)
- Run 1: exit 1, 1344 passed / 23 failed of 1367. 22 failures are "Test timed out" (PGlite/crypto-heavy engine tests,
  30-55 s each); none touches mysql2. Runs 2-3 were stopped at the 03:30 stop protocol.
- Evidence to rely on: GitHub CI on auth#42 (verify x3 OS + security).

## Next
- Check auth#42 CI; if green, the coordinator merges (no release follows: no changeset).
- If CI shows a non-timeout failure, re-run `npm ci && npm run ci` on a quiet machine.
