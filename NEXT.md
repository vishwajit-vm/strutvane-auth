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

Held for the lead's decision on RFC-0030 (hub#78). Do not merge before that. Do not run
`changeset version` here.

## Done

- `auth:recover`: list admins or a team's owners, reset a password, create an admin, reset second
  factors, sign out everywhere; audit record through the framework log (`recover-audit.ts`).
- Admin commands boot the app for its mailer and event bus (`identity/app-ports.ts`).
- Credentials epoch checked on every request (migration `add_credentials_epoch_columns`).
- Hardening after the security review:
  - **Pending and late enrollments.** A second-factor reset also deletes passkey registration
    challenges. Every enrollment (TOTP setup and confirmation, recovery codes, passkey
    registration) checks after its write that its session still stands (`core/enrollment.ts`,
    `sessionStanding`, `keepEnrollment`). If not, the enrollment is undone and the request answers
    `unauthenticated`.
    - A passkey taken back after a real revocation also signs the account out again: sessions are
      deleted and the epoch is raised, which retires tokens.
    - A rotation by the user's own request (a team switch) only fails the enrollment; nobody is
      signed out and no token is retired.
    - A confirmation never confirms a secret set up after the reset. It compares its own
      `confirmedAt` with a tolerance under 1 s, for `timestamp` columns without fractional seconds.
  - **Root.** Every command that opens the app's database refuses to run as root unless
    `--allow-root`, through one helper (`refuseRoot`, `ALLOW_ROOT_FLAG` in `command-support.ts`).
  - **`--password-env`.** A NAME that a `.env` or `.env.*` file defines is refused
    (`env-file-names.ts`). It drops a byte order mark, matches file names in any case, and on
    Windows matches variable names in any case.
  - **Audit file.** Written by the framework's log driver; auth opens no file itself.

## Left open

- The framework's safe-file guard (framework PR #74): raise auth's framework floor once framework
  0.5.9+ ships.
- On a store without credentials epochs, an API token created from a session that existed only
  while a passkey was being taken back is not revoked.
- A fresh sign-in in the same browser during a passkey registration reads as a revocation, so the
  account is signed out once (documented in `core/enrollment.ts`).
- With Better Auth identity, `auth:migration` opens the database but has no root check.
- `install:auth` and `auth:migration` keep no root check: they only write project source files.

## How to verify

```
npm ci && npm run ci
npx vitest run test/engine/enrollment-revocation.test.ts test/command-guards.test.ts test/env-file-names.test.ts test/recover-command.test.ts
```

`npm run test:integration` needs Docker (PostgreSQL 18, MySQL 8.4, MariaDB 11.4).
