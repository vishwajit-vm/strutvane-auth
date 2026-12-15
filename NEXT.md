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
