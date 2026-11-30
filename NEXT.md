# NEXT: `fix/hardening-2` (@strutvane/auth, after 0.2.0-next.2)

Branch progress for the next session (HANDOFF §2 rule 5). Status of the whole ecosystem is in the hub's `STATE.md`. Worktree: `C:\personal_projects\strutvane-work\auth-sec2`.

## State on 2026-11-27 (read first)

- **Committed:** only item 1 (`e0f933f`). **Items 2–5 are UNCOMMITTED files in the worktree**, on purpose: the office git identity was active that day, so the lead said no `git commit`, `push`, `gh`, publish or stage. Nothing was committed or pushed. The next session commits them (after `node scripts/identity-check.mjs` prints `OK`), by path, signed off.
- **Gate:** see "Results" below. Not pushed, not staged, not released.

## Done

1. **Adding a tenant member goes through an invitation** (committed `e0f933f`, 2026-11-25): `POST {api}/auth/tenants/:id/members` mails an invitation (202, the same body for every address).
2. **Recovery paths remove credentials** (one helper, `src/engine/core/credentials.ts`, `removeCredentials`):
   - **Password reset** (`password-reset.ts`) and the **first mailbox proof of a never-verified account** (`verification.ts` `proveMailbox`: verification link in another browser, email-link sign-in): delete passkeys, clear the TOTP secret and recovery codes, revoke personal access tokens and every session, delete reset/email links and remembered devices. Events: `passkey.removed` (each), `two-factor.disabled`, `token.revoked` (each), `session.revoked`. The owner is mailed the list: `password-changed` mail now has `via` and `removed`; new mail kind `credentials-removed` (sent only when something was removed). `RemovedCredentials` is exported from the root (names and counts only).
   - **Password change in settings** (`passwords.ts` `change`): revokes other sessions AND personal access tokens (new), links and devices; KEEPS passkeys and TOTP by default. **Awaiting the lead's decision** on that default: the behaviour is one option, `passwords.keepSecondFactorsOnChange` (default `true`; `false` also removes passkeys and TOTP, like a reset). Validated at boot (boolean only).
   - A passkey-only account setting its **first password** keeps its passkeys and TOTP even with the option `false`.
   - Table test: `test/engine/recovery-credentials.test.ts` (credential type × recovery path, 6 paths × 4 credentials, memory/SQLite/PGlite; checks the mail list and the events).
3. **Leaving an impersonation signs out** (`impersonation.ts` `stop`): ends the impersonation session, 204, never starts an admin session. `impersonationStillAllowed` (now exported from `core/sessions.ts`) is checked first; a demoted admin, or a target who became an admin, is signed out with no `impersonation.stopped` event. Tests in `test/engine/impersonation.test.ts`: only the impersonation cookie (fresh browser) → no session of the admin; demoted admin → no session; target promoted → same. `test/engine/redaction.test.ts` signs the admin in again before logout.
4. **Step-up:** creating a personal access token (`tokens.ts` `create`) and finishing a passkey registration (`passkeys.ts` `register`; the options step already had it) need a recent password confirmation. New matrix test `test/engine/step-up.test.ts` (8 sensitive actions × 3 stores: refused after the window, nothing changed, allowed after a fresh confirmation). Existing tests that minted tokens now confirm first.
5. **Lows:**
   - **Verification link:** `GET /email/verify/:id/:hash` shows a script-free HTML page (CSP `default-src 'none'`, `no-referrer`, `no-store`) with one button that POSTs the same URL; `POST` verifies (JSON, or a page when the form asks for `text/html`). `routes.ts` (route handlers may now return a `Response`). Test: `test/engine/verification-page.test.ts`; `http.test.ts` lists the POST route; `v2-decisions.test.ts` uses POST.
   - **Plain-http app URL** (`config.ts` `assertSecureCookieOrigin`): refused at boot outside local hosts (loopback, `*.localhost`) whenever a cookie feature is on (`password`, `registration`, `emailVerification`, `emailLink`, `passkeys`, `twoFactor`, `impersonation`). The default config (password on) needs https too. Tests in `test/engine/primitives.test.ts` (each feature alone; nothing-with-cookies allowed).
   - **First admin on MySQL/MariaDB** (`first-admin.ts`): a singleton guard row in the NEW migration `migrations/2026_11_27_000001_create_auth_locks_table.ts` (`auth_locks`), created with `INSERT IGNORE`, locked with `SELECT … FOR UPDATE` before the role check; a missing row fails closed. `AUTH_MIGRATIONS` lists it. Unit test checks the rendered order; real-server test `test/integration/first-admin-mysql.test.ts` (MySQL 8.4 and MariaDB 11.4 containers, uniquely named, removed after; 8 parallel runs under REPEATABLE READ and READ COMMITTED). New dev dependency `mysql2` 3.24.6 (exact, the framework's own version; lockfile updated).
   - **User deletion instead of `ON DELETE CASCADE`:** auth's `user_id` columns are text, so no foreign key is possible (only `user_roles` has one). New `src/user-deletion.ts`: `deleteUserAuthRows(db, id)` (exported from the root) deletes sessions, tokens, passkeys, recovery codes, one-time links, memberships and roles on the given connection; `registerUserDeletion` hooks `resource.onWrite` (SQL stores: in the delete's own transaction, rolls back with it) and `resource.afterCommit` (memory driver: `auth.system.forgetUser`, new). The provider registers it for the native engine. Test: `test/user-deletion.test.ts` (every table, SQLite + PGlite, rollback keeps rows, other user untouched; `forgetUser` on 3 stores).
   - **Equal work for known and unknown addresses:** reset and email-link requests and sign-up (with verification on) now do the lookup, the writes, the team and the mail in the background, after the answer (`verification.ts` `bindRegistration` sets only the cookie now; `recordRegistration` stores the binding). Deterministic test `test/engine/equal-work.test.ts` (same store/counter call sequence before the answer). Statistical test (Mann-Whitney U on PGlite, 60 interleaved pairs per flow) is `test/engine/equal-work.perf.test.ts`, run by `npm run test:perf` (timings stay out of the deterministic gate, per the synced perf config).
- **Docs:** README (feature table, routes, security notes). **Changeset:** `.changeset/account-recovery-and-step-up.md` (minor, pre `next`), covering items 1–5.

## Results (2026-11-27, Windows, Node 24, all on the uncommitted tree; agent-reported until the coordinator re-runs them)

- `npm ci`: OK.
- `npm run ci` 3× in a row: **green 3/3**, each 50 files / 962 tests passed; coverage statements 95.2 %, branches 90.5 %, functions 96.3 %, lines 96.5 % (thresholds 90/85/90/90). Lint: one pre-existing info (template literal in `commands.ts`), no errors.
- Integration (`npm run test:integration`, Docker, once): **5 files / 70 tests passed** (PostgreSQL 18.7, MySQL 8.4, MariaDB 11.4); every `sv-auth-it-*` container was removed afterwards (`docker ps -a` shows none).
- `npm run test:perf`: 3 passed (equal-work timing, z < 4.5 for all three flows).
- Regression checks against the previous code (files swapped back temporarily, then restored):
  - timing test with the old `password-reset.ts`: **fails**, z = 6.64;
  - MySQL/MariaDB race with the old `first-admin.ts`: **fails** 5 of 6 (MySQL REPEATABLE READ: deadlock error instead of `first_admin_exists`; MySQL READ COMMITTED: 3 of 8 runs created an admin; MariaDB REPEATABLE READ failed; MariaDB READ COMMITTED happened to pass).

## Failures seen on the way (fixed)

- A full parallel run with the statistical timing test inside the unit suite made unrelated PGlite tests time out (30 s) under load: moved the timing test to `*.perf.test.ts`.
- Tests that read the new account right after `register` needed `await h.auth.idle()` (the account is now written after the answer).

## Half-done / not done

- **Not committed, not pushed** (see the top).
- **Awaiting the lead:** default of `passwords.keepSecondFactorsOnChange` (keep or remove passkeys and TOTP on a password change in settings).
- **User deletion hook** matches the resource named `User` (or permission type `user`); an app with a differently named users model is not covered. Not exercised end to end through the framework's CRUD `DELETE` (unit-tested with the framework's real hook registry and transactions). A soft delete also triggers it (sessions end; the row stays).
- The mailed verification URL is `{appUrl}/email/verify/…` while the engine serves `{api}/auth/email/verify/…` (an existing gap, not changed here): the UI page at that URL must POST to the API (or link to the engine's GET page).
- Registration with verification now creates the account after the answer; a storage failure there is only logged (the answer was already `verification-sent`).

## Next

1. Run `node scripts/identity-check.mjs` (hub); only on `OK`: commit items 2–5 by path, signed off, conventional messages (one commit per item is fine), on `fix/hardening-2`; push the branch.
2. Coordinator re-runs `npm ci` + `npm run ci` 3× and `npm run test:integration`.
3. Lead: decide `keepSecondFactorsOnChange`.
4. Dependents:
   - **@strutvane/ui**: "leave impersonation" now signs out (send the admin to sign in); the verify-email page must POST; token creation and passkey registration may answer `password_confirmation_required` (show the confirm dialog).
   - **mail templates** (the app's `AuthMailerToken` binding / installer): render `removed` in `password-changed` and the new `credentials-removed` kind.
   - **skeleton / create-strutvane**: `node strut auth:migration` must copy the new `auth_locks` migration; APP_URL must be https outside localhost (boot now refuses http for cookie features).
5. Then `changeset version` → merge to auth `main` (release-enabled) → stage `0.2.0-next.3` (lead approves on npm).

## How to verify

```bash
npm ci
npm run ci                      # 3x in a row
npm run test:integration        # Docker: postgres:18.7-alpine, mysql:8.4, mariadb:11.4 (removed after)
npm run test:perf               # timing tests, on a quiet machine
```
