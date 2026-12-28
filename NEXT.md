# feat/auth-kits: auth kits for @strutvane/auth (RFC-0030, accepted: decision #150, hub#78)

# fix/test-cleanup: auth's test runs leave no temp folders, containers or volumes (2026-12-15)

Branch off `origin/main` ee22043. PR to `main`, not merged. Test-only: no changeset.

- **Why:** developers' machines collected thousands of temp folders and hundreds of anonymous
  Docker volumes from Strutvane test runs. auth's integration suite removed its PostgreSQL,
  MySQL and MariaDB containers with `docker rm -f` (no `-v`), so each run left 5 anonymous volumes.
- **Done:**
  - `test/support/run-hygiene.ts` (first `globalSetup` in both configs): one temp root per run
    (`sv-auth-run-*`), `TMPDIR`/`TMP`/`TEMP` point at it, teardown removes it and fails the run if a
    test left anything inside (Node's `node-compile-cache` is ignored: a tool cache); roots of
    killed runs are swept by the next run.
  - `test/support/docker-hygiene.ts`: `docker rm -fv`, labels `strutvane.test.suite=auth` +
    `strutvane.test.pid`, exit/signal cleanup (`trackContainer`, registered before `docker run`),
    and a sweep of this suite's containers whose starting process is gone. Used by
    `test/integration/global-setup.ts`, `mysql-identity.test.ts`, `first-admin-mysql.test.ts`.
  - Unit tests: `test/run-hygiene.test.ts`, `test/docker-hygiene.test.ts`.
- **Proof (Windows, 2026-12-15):** integration before: 5 containers, **5 volumes left**; after:
  5 containers, **0 left** (114 passed). Unit temp leftovers 0 before and after.
- **Gate (this machine at ~97% CPU, slot runner):** `npm run ci` twice: 1132 passed, 1 failed each
  time, a 30 s timeout in a different process-spawning file each run (`engine/passkeys`,
  `team-commands`); both pass alone (`npx vitest run <file>`). Coverage and build not reached.
- **Next / verify:** `npm ci && npm run ci` (3x, on a quiet machine: under 97% CPU the unit gate
  timed out in many process-spawning tests); `npx vitest run --config vitest.integration.config.ts`
  with Docker, then `docker volume ls -qf dangling=true` unchanged.

2026-12-28: merged `origin/main` 83bb33f (through feat/auth-recover, auth#44). Conflicts: NEXT.md (this section on top,
main's notes below) and the imports of `test/integration/mysql-identity.test.ts` (both kept: docker-hygiene and main's
new store-contract helpers).

---

# feat/auth-recover: `node strut auth:recover` (RFC-0030 §5), PR #44 (2026-12-28)

Kits are presets of the `config/auth.ts` switches: `api` (Sanctum), `headless` (Fortify),
`basic` (Breeze), `full` (Jetstream, default). Auth reads only the switches, never the kit name.

## Done

- `src/kits.ts` (subpath `@strutvane/auth/kits`): the table as data (`AUTH_KITS`), `kitFeatures`
  (answers for registration / teams / sign-in method; asked switches default off), `kitsMatching`,
  `planKitSwitch` (asked switches keep their value; hand-changed ones are kept unless
  `resetCustom`).
- `src/kit-source.ts`: edits only the `features` object of `config/auth.ts` (literal true/false
  entries, a marker comment); refuses spreads, expressions, duplicates; keeps CRLF; never throws
  (fuzzed in `test/kit-source.test.ts`).
- `src/kit-command.ts` `auth:kit` (registered in `commands.ts` with one line, wrapped by
  `guardedCommand`): status; upgrade copies missing migrations; downgrade counts through
  `IdentityAdmin.kitImpact` (`store.credentialImpact`, one SQL query per engine), refuses teams
  data and stranded accounts, revokes tokens before writing (`kitSwitch.revokeAllTokens`), needs
  `--confirm` or a typed kit name (`readVisible`), atomic file replace.
- `install:auth --kit`; `authConfigSource(kit)` replaces the old hand-written default.
- `GET {api}/auth/features` (`src/features-report.ts`, provider case).
- New switches `browserSessions` (routes + service gated) and `screens`; passkeys block derived
  from `APP_URL` when missing (the installer writes `passkeys: true` without one: boot failed).

## Security review (security-reviewer agent, on a9fac41): no critical or high

Fixed on this branch, each with a test:
- counting refuses an app whose identity would be in memory unless it asks for memory;
- a run on the kit already written sweeps live API tokens when API tokens are off (after the
  restart, or after a hand edit), and the restart message says to run it again;
- every kit switch must load exactly as the text reads, or nothing is written;
- an entry on the `features {` line is moved below the marker, and non-kit entries must survive;
- an edit made while the prompt waited is never overwritten;
- the passkeys hint names the derived relying party and says to pin it in production.

Left: no audit-file record of a kit switch or of the mass token revoke yet (see "Left" below); a
stored-rpId check at boot.

## Verified (targeted runs only, through capped.cmd; full gate is GitHub CI)

- lint + typecheck clean; kits 14, kit-source, kit-command 19, store contract (memory, SQLite,
  PGlite), features endpoint 4, kit-switch (3 stores), hidden-prompt, provider-v2, v2-decisions,
  feature-defaults and the other affected files: all passed (agent-reported).

## Merged with main (auth#44, `auth:recover`, 83bb33f), 2026-12-28

Both features stay complete. auth#44 brought `auth:recover`, the credentials epoch, enrollment
revocation (`core/enrollment.ts`), the shared command plumbing (`command-support.ts`), the root
rule and the `--password-env` `.env` check.
- `auth:kit` uses the same root rule (`refuseRoot`, `ALLOW_ROOT_FLAG`): it opens the database on a
  downgrade.
- One copy of each helper: `guardedCommand` moved into `command-support.ts` next to `guarded`;
  `kit-command.ts` uses the shared `processTerminal`, and its `AuthCommand` types now come from
  `command-support.ts`.
- `admin.ts` has both `kitImpact` / `revokeAllTokens` and `recovery()`; `close()` waits for mail
  (from main).
- `provider.ts` keeps `featuresReport`; the event sink now comes from `identity/app-ports.ts`.
- After the merge review: a downgrade prints the target database and `APP_ENV` (`IdentityAdmin.target()`,
  shared with `auth:recover`) before the impact and the confirm; the bulk token revoke boots the
  app's ports (`bootAppPorts`) so `token.revoked` events reach the app's listeners, and says so
  when the app could not be booted; the purge SQL hint points to `auth:recover --reset-2fa` for a
  per-account reset with events and an audit record.

## Left (and why)

- Teams follow tenancy: `config/tenancy.ts` turns teams on; `auth:kit` cannot change tenancy
  (it is the framework's). The status says so.
- Upgrades copy missing migrations and print `node strut migrate`: add-on commands cannot call
  other CLI commands, and running migrations here would duplicate migrate's production guard.
- ui gating of screens: ui must read `GET /auth/features` (strutvane-ui change).
- The audit record of an `auth:kit` run (RFC-0030 §2.1 step 5): `auth:recover`'s writer
  (`recover-audit.ts`) is now on main, but its record shape is recovery-specific. Generalising
  it so both commands share one writer is a follow-up.
- A top-level `registration: true` is not edited: `auth:kit` refuses and says to remove it.
- A token created between `revokeAllTokens` and the file write survives (the app is still on
  the old kit then); a second `auth:kit` run revokes nothing new because the switch is off. Restart
  the app after a downgrade.

## Next

- CI on the PR (Linux, Windows, macOS); fix anything the full suite finds.
- The coordinator gates this branch 3x, then versions both changesets (auth-recover and the
  kits) into one auth release. Do not run `changeset version` here.
- The installer (create-strutvane `feat/auth-choice`) consumes `@strutvane/auth/kits` once this
  is released.

## How to verify

```
npm ci && npm run ci
npx vitest run test/kit-command.test.ts test/kits.test.ts test/kit-source.test.ts test/command-guards.test.ts test/recover-command.test.ts test/engine/enrollment-revocation.test.ts
```

`npm run test:integration` needs Docker (PostgreSQL 18, MySQL 8.4, MariaDB 11.4).
