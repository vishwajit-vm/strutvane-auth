# fix/0.5.3-acceptance: @strutvane/auth 0.5.3 (2026-12-19)

Fixes the auth defects of the 2026-12-15 acceptance run (hub
`packages/_work/_acceptance/ACCEPTANCE-2026-12-15-nodocker-api-teams.md`). Started 2026-12-15
(WIP 268d80c, fc70b0d, untested), finished and tested 2026-12-19.

- **B-05 done:** `GET|DELETE {api}/auth/teams/:team/invitations[/:id]` (owners only; expired not
  listed; revoke single use, event `tenant.invitation.revoked`; another team's id → 404).
  Tests: `test/engine/teams.test.ts` (3 stores), `test/teams-api.test.ts`.
- **B-06 done (auth side):** mail links to `{api}/auth/team-invitations/<token>` (provider default;
  `links.invitationPath` overrides, `checkLinkPath` refuses hosts/queries/`..`); GET shows a page
  (reveals and accepts nothing), the page's button / a JSON POST accepts. Team screens in
  `@strutvane/ui` are still not built (ui's part of B-06); installer/README wording is ui/installer's.
- **B-07 done:** `src/http/problem.ts` renders every auth answer in the framework's problem shape
  (registry + catalogs, `instance`, `traceId` from the hook payload's `requestId` when the framework
  sends one: framework 0.5.0 does not, so `traceId` appears only with a framework that does).
  Invitation tokens are replaced by `{token}` in `instance`.
- **B-08 done:** team commands' `hidden` is a getter reading `config/tenancy.ts` as text
  (`tenancyEnabledInSource`; the WIP's JSON.parse never matched the skeleton's file).
- **B-09 done (2 of 3):** `POST /teams` takes `slug`; `auth:user:create` says when the account is
  in no team. The `last_admin` CODE is kept (stable code, RFC-0003); only its title says owner.
- **B-16 done:** `auth:token:create|list|revoke` + `IdentityAdmin.createToken|listTokens|revokeToken`
  + `auth.system.createToken|listTokens|revokeToken` (shared `mintToken`). Tests:
  `test/token-commands.test.ts`. The Ready-box mention is the installer's part.
- **B-19 done (opt-in binding, the coordinator's decision of 2026-12-19):** a token reaches team
  data only when created bound to one team: new nullable `personal_access_tokens.team_id`
  (additive migration `2026_12_19_000001_add_team_id_to_personal_access_tokens_table.ts`, in
  `AUTH_MIGRATIONS`, not in the boot column check), set by `auth:token:create --team <slug|id>`,
  `IdentityAdmin.createToken({ team })`, `auth.system.createToken({ teamId })` (membership checked
  at creation; `validation_failed` on `team`). The settings route keeps making unbound tokens.
  `native.ts`: header (valid UUID) else bound team = requested; acts only if requested == bound,
  teams on, member now, team exists; else no tenant, roles `[]`, `attrs.tokenTeam` = requested.
  Provider resolvers: session → `tokenTeamResolver` → header (service actors only), so a refused
  team is a 403. Unbound / pre-0.5.3 tokens: no team (403 with a team header, as before without).
  Stores write `team_id` only for bound tokens, so an unmigrated app keeps working; `--team` on an
  unmigrated app says to run `auth:migration` + `migrate`. Tests: `test/token-teams.test.ts`,
  `test/teams-api.test.ts` (B-19 provider wiring), `test/token-commands.test.ts` (`--team`,
  refused teams, unmigrated schema), store contract (3 stores + MySQL/MariaDB integration).
- Security review (agent, 2026-12-19): 0 critical/high; 2 lows fixed (token-name control chars,
  token in `instance`); the medium (pre-0.5.3 tokens gaining team reach) is fixed by the binding
  above: existing tokens keep their old access.

- Gate 2026-12-20 on 1436fc4 (agent-reported): lint + typecheck clean; `vitest run --coverage`
  71 files / 1,218 tests, coverage 94.82 / 90.46 / 95.57 / 96.31; `tsdown` build OK;
  `npm run test:integration` (Docker) 8 files / 116 tests, no containers left. Two full
  `npm run ci` runs each stopped on one 30 s load timeout in a file this change does not touch
  or that passed alone (`team-commands` B-08 on 9b1c4c5, then made lighter in 1436fc4;
  `engine/storage-failures` on 1436fc4, 9/9 alone), so the coverage numbers above come from
  `vitest run --coverage --testTimeout=120000`. The coordinator's 3x gate is the real check.
- Security review of 4082b19 (agent, 2026-12-20): 0 critical/high; every finding fixed on this
  branch (f476a1c WIP, finished and tested in 21ad81b, e8f28fe, af60d31, 54df7b1):
  1. A token holds only the membership it was bound through: new nullable
     `personal_access_tokens.team_member_seq` (same 0.5.3 migration) = the `team_members.seq` at
     binding; the engine compares it on every request, so a member removed and added back (any
     role) never revives an old token. Every membership-ending path deletes that user's tokens
     bound to that team (`teams.removeMember`, which is also "leave", and `system.removeMember`;
     auth has no team deletion, and a token for a deleted team is refused by `findTeam`;
     `forgetUser` already deletes all tokens). `team_members` has no `created_at`, so the row key is
     used instead of a timestamp compare. Tests: store contract (seq kept on role change, new on
     re-add; `deleteTeamTokens`), `token-teams` attack tests (re-add through the engine and behind
     it), `engine/teams` (remove, leave, last owner, system path), `token-commands`.
  2. A team-bound token with teams off gets no roles (never platform roles). Test in `token-teams`.
  3. `tokenTeam` is always set by the engine on token actors (`null` without a team);
     `withoutTokenAttributes` strips `tokenTeam`/`tokenAbilities` from the app's `actorAttributes`
     (token and session actors); `tokenTeamOf` needs both keys. Attack tests in `token-teams`.
  4. README "Security notes": redact `/team-invitations/<token>` in proxy/CDN logs; auth's own
     route-failure log names the pattern only (`problem-renderer` test, which now really reaches a
     store failure); framework request log = framework#56.
  5. `config/tenancy.ts` `header` (default `X-Tenant-Id`) feeds both the provider's
     `headerResolver` and the engine's token team (`tenantHeaderName`, invalid name stops the
     boot). Tests: `http-tenancy`, `teams-api`.
  6. The invitation form's `_token` IS verified: the framework's CSRF check runs before auth's
     hook and checks `_token` on cookie-carrying urlencoded posts (419 without/forged). Kept, and
     pinned by `csrf-origins` (whole pipeline).
- Gate 2026-12-20 on 54df7b1 (agent-reported, ONE run via the slot runner): `npm ci` + `npm run ci`
  exit 0: 71 files / 1,239 tests, coverage 94.84 / 90.43 / 95.59 / 96.35, build OK.
  `npm run test:integration` (Docker) 8 files / 120 tests, no containers or volumes left.
- Follow-up review of e6a258d (coordinator, 2026-12-20): items 1-5 closed, no medium+. Done:
  - L-1 (e6e963f): new store operation `removeMemberWithTokens` (memory, SQLite, PostgreSQL with a
    savepoint for the unmigrated schema, MySQL/MariaDB): member row + that user's tokens bound to the
    team in ONE transaction under the last-owner guard. `teams.removeMember` (remove/leave) and
    `system.removeMember` use it; on `not-found` both still run `deleteTeamTokens` (idempotent
    cleanup). The event is emitted after the removal commits; a failing token delete rolls the
    removal back, so there is nothing to announce until the retry succeeds. Tests: store contract
    (3 stores + MySQL/MariaDB integration), SQLite and PGlite triggers that fail the token delete
    once (both rows kept, retry removes both), unmigrated schema (SQLite + PGlite), a cleanup that
    fails once then succeeds (`token-teams`), the team route's not-found cleanup (`engine/teams`).
  - L-3 (7856797): tenant header must match `^[A-Za-z0-9-]{1,64}$` (message says so) and may not be a
    reserved header (authorization, proxy-authorization, cookie, host, forwarded, x-forwarded-*,
    x-real-*, cf-*, x-xsrf-token, x-csrf-token, x-request-id, x-correlation-id, connection, te,
    upgrade, transfer-encoding, content-*). Tests: `http-tenancy`.
  - I-1 (91f49bf): the Better Auth adapter strips the token keys too (integration test).
  - I-2 (8befaa5): `withoutTokenAttributes` uses `Object.fromEntries` (`__proto__` test).
  - I-3 (aea44a4, 00a1d25): `isMissingTokenTeamColumn` matches PostgreSQL 42703, MySQL errno 1054 /
    `ER_BAD_FIELD_ERROR`, node:sqlite's exact messages, only for the 0.5.3 columns, through `cause`
    (`test/store-columns.test.ts` with real SQLite + PGlite errors); the code scan allow-lists the
    two driver codes.
  - L-2 deferred: issue https://github.com/vishwajit-vm/strutvane-auth/issues/32 (per-membership id).
- **I-4, databases that ran the earlier 0.5.3 migration (acceptance/demo apps only, never
  released):** the migration `2026_12_19_000001_add_team_id_to_personal_access_tokens_table` was
  changed in place (it now also adds `team_member_seq`). A database that already ran the earlier
  version records it as applied and lacks `team_member_seq`: binding a token then fails with the
  "run auth:migration + migrate" message. Fix such a database with `node strut migrate:rollback --step=1`
  when that migration is the most recently applied one (check `node strut migrate:status`), then
  `node strut migrate`; otherwise `node strut migrate:fresh` (drops all data). Not in the CHANGELOG: no released version had it.
- Gate 2026-12-20 on 00a1d25 (agent-reported, via the slot runner): `npm ci` + `npm run ci` exit
  0: 72 files / 1,251 tests, coverage 94.91 / 90.52 / 95.62 / 96.42, build OK (the first run on
  e72bef7 failed only on the error-code scan of the new driver codes, fixed in 00a1d25).
  `npm run test:integration` (Docker) on e72bef7: 8 files / 123 tests, no containers or volumes
  left (00a1d25 changes a unit test only).
- **Test flakes fixed (304f8a3, 2026-12-20, test-only, no changeset):**
  1. `test/app-database.test.ts` "PostgreSQL in the CLI" got `{}` from the recording server once in
     the coordinator's 3x gate. Cause: the recording server runs in the same process as the pg
     client; a worker stalled longer than `CONNECT_TIMEOUT_MS` (10 s) lets the client's connect
     timer fire before the server reads the startup message. Reproduced by blocking the loop 10.5 s
     after the server accepts (partial record, "Connection terminated due to connection timeout").
     Not an SSLRequest (one plain connection, no TLS; checked) and not a second connection. Fix:
     both PostgreSQL tests (CLI and provider) fake `setTimeout`/`clearTimeout` while connecting
     (`withoutConnectTimeout`) and wait for the first complete record (`credentials()`, bounded by a
     real timer). The server also answers SSLRequest/GSSENCRequest with `N`, and `PG*` env vars are
     cleared like `DB_*`/`APP_*`. With the 10.5 s stall injected, both tests pass. New helper
     tests: SSLRequest + startup in one write, `credentials()` failure message.
  2. CI integration (run 50600060010) passed 123/123 but failed on 4 unhandled 57P01 errors from
     `postgres-store.test.ts`. Cause: `pool.end()` resolves before idle clients' sockets close, so
     `DROP DATABASE … WITH (FORCE)` reached them, and the pools made in the counters / failure /
     end-to-end tests had no `error` listener. Fix: every test pool comes from `testPool()`
     (listener + client tracking) and `closePool()` waits until all sockets are closed (also used
     by `createDatabase().drop()` and the tenancy file). Regression test: a forced drop after
     `closePool` reaches no client of the pool.
- Gate 2026-12-20 on 304f8a3 (agent-reported, via the slot runner): `npm ci`, then `npm run ci` 3x
  exit 0: 72 files / 1,253 tests each, coverage 94.91 / 90.5 / 95.62 / 96.42.
  `npm run test:integration` (Docker) once: 8 files / 125 tests, no unhandled errors, no
  containers left. GitHub CI run 50602074432: integration green; `verify (windows-latest, node 26)`
  failed on two 30 s timeouts in untouched SQLite tests (`team-commands` B-08,
  `user-deletion` sqlite hook) that stalled together on that runner (4.3 s / 3.8 s on Windows
  Node 24 in the same run); the next push runs CI again.
- PR: https://github.com/vishwajit-vm/strutvane-auth/pull/31 (not merged).

**Verify:** `npm ci`, `npm run ci`, `npm run test:integration` (Docker).
**Next:** coordinator gate 3x, PR review, merge. Possible later: a team picker for tokens in the
settings screen (needs ui + a route field; not in 0.5.3).

# fix/0.5.1-db-engines: @strutvane/auth 0.5.1 (2026-12-13)

Fixes the auth blockers of the 2026-12-13 no-Docker acceptance run (hub
`packages/_work/_acceptance/ACCEPTANCE-2026-12-13-no-docker.md`):
- **N-03 (MySQL/MariaDB in memory):** new internal store `src/engine/store/mysql.ts` on the
  framework ORM `Connection` (the app's `DatabaseConnectionToken`, else `openDatabase` from the
  same settings). `createAppIdentity` never falls back to memory once a database is configured,
  and refuses memory in production (explicit `session.driver: 'memory'` included) and an app
  with no database in production. Unknown engines / unbuilt drivers stop the boot.
- **N-02 (.env-only DB_PASSWORD):** the provider passes `app.env()` values (`DATABASE_ENV_KEYS`)
  as `env` to the framework's `databaseSettings`; `environment` falls back to `app.environment`.
- **charts N-08 (coordinator):** `filterableFields` for role-only resources reads the non-hidden
  fields of `.strutvane/resources.json` (`src/resource-fields.ts`, `createPermissionProvider`
  option `resourceFields`), only for actors whose roles grant `viewAny`/`view`.
- Better Auth deprecation text no longer says "0.3".
- Tests: store contract moved to `test/support/store-contract.ts` (+2 cases: byte-exact compares,
  last owner) and run on real MySQL 8.4 / MariaDB 11.4 in `test/integration/mysql-identity.test.ts`
  (contract, parallel races, createAppIdentity with the password only in `env`, never-memory);
  `test/integration/skeleton-config.test.ts` boots the framework `Application` with DB_PASSWORD
  only in `.env` on real PostgreSQL; unit: `test/app-identity.test.ts`, `test/app-database.test.ts`
  (N-02 without Docker, key list checked against the framework), `test/resource-fields.test.ts`.
- Gate 2026-12-13 (agent-reported): `npm run ci` exit 0, 65 files / 1,119 tests, coverage
  94.64 / 90.28 / 95.43 / 96.1; `npm run test:integration` (Docker: PostgreSQL, MySQL 8.4,
  MariaDB 11.4) 8 files / 114 tests. The first gate run failed once on the error-code scan
  (mysql2's `ER_BAD_FIELD_ERROR` / `ER_NO_SUCH_TABLE`, now allow-listed as not ours).
- Open for review: auth now reads the framework-generated `.strutvane/resources.json` (format
  version 1) directly; the framework has no public runtime API for v2 resource metadata. If the
  lead prefers a framework token/API, this is the one place to switch.

# feat/framework-0.5: @strutvane/auth 0.5.0 for the 0.5 core train (2026-12-13)

- Peer, dev dependency and `strutvane.compat`: `^0.5.0` / `0.5.0` / `^0.5.0`
  (`test/packaging.test.ts`). Lockfile resolves framework 0.5.0 from npm. Changeset
  `framework-0-5.md` (minor → 0.5.0). README and CLAUDE.md say 0.5.
- Framework 0.5 changes read for auth: the CSRF check now compares `Origin` on every
  cookie-carrying write and runs before the `http.onRequest` hook, so it covers auth's endpoints.
  Nothing in auth broke (unit suite unchanged), but a cross-origin front end now needs its origin
  in the framework's `validateCsrfTokens({ origins })` as well as `auth.trustedOrigins`.
  `test/csrf-origins.test.ts` drives the whole pipeline (`Application.handle`) to pin that down;
  documented in `AuthConfig.trustedOrigins`, the provider header, README "Security notes" and
  the changeset. `ScreenRegistry`: auth registers no screens (none are built yet), so nothing to do.
- Found (framework, not auth): the framework 0.5 changelog says to list such origins in
  `csrf.origins` in `config/session.ts`, but the v2 `Application` does not read it (a SPA listed
  there still got 419); `validateCsrfTokens` in `bootstrap/app.ts` works.
- Gate 2026-12-13 (Windows, Node 24, framework 0.5.0 from npm): `npm ci`, `npm run ci` 3x:
  64 files, 1,105 tests passed each run (coverage above the thresholds). `test:integration`
  (Docker, real PostgreSQL): 7 files, 81 tests passed.
- README audit (coordinator, 2026-12-13): npm version badge, status = released plain 0.x on the
  0.5 train, `node strut add auth` then `install:auth` (auth has no `strutvane.installer`, so `add`
  alone installs the package but doesn't register the provider; follow-up), "Not built yet"
  matched to ui's screens and `@strutvane/social-login`, log-viewer link, docs site link. Still
  stale outside the README: the Better Auth DeprecationWarning text in `src/identity/better-auth.ts`
  says "removed no earlier than 0.3".
- Merge order: framework 0.5.0 is live; this can merge on its own (no ui dependency).

# feat/framework-0.4: @strutvane/auth for the 0.4 core train (2026-12-06)

- Peer, dev dependency and `strutvane.compat`: `^0.4.0` / `0.4.0` / `^0.4.0`
  (`test/packaging.test.ts`). Changeset `framework-0-4.md` (minor, 0.4.0). README and CLAUDE.md
  say 0.4.
- Gate against a local `npm pack` of framework 0.4.0 (framework main 44a8ed5, content e9129fa),
  installed with `--no-save`, `STRUTVANE_TEST_DOCKER=off`: nothing in auth broke. Its tables are
  all `internal` and it uses no ORM relations or includes, so the allow-list, the include cap and
  the pivot-write rule don't reach it. `test:integration` (Docker) was not run locally.
- `package-lock.json` still locks framework 0.3.0: 0.4.0 isn't on npm yet, so CI is red until it
  is. After the lead approves framework 0.4.0: `npm install`, commit the lockfile, re-run the gate.
- Merge order: framework 0.4.0 live → ui → designs → auth → skeleton → installer re-vendor.

# fix/0.3.x-acceptance: @strutvane/auth 0.3.1 (2026-12-06)

From the 0.3 acceptance run (hub `packages/_work/_acceptance/ACCEPTANCE-2026-12-05-0.3.md`).

- **G-12 / F-26 `auth:user:create`** (`src/commands.ts` `createUserCreateCommand`, `src/admin.ts`
  `IdentityAdmin.createUser`): `--role <role>` (repeatable; unknown roles refused before any write,
  exit 3), `--verified`, `--name` optional (defaults to the part before the @), a hidden prompt
  (asked twice) when `--password-env` is not given, a taken email refused before the prompt
  (exit 4); notes after creation when the account is unverified or has no role. Usage text says
  `node strut`, never `sv` (the tenant commands too).
- **Decision #142** (`src/engine/config.ts`, `src/engine/auth.ts`, `src/install.ts`):
  `passwords.rejectCommon` (default `true`) runs `commonPasswordCheck` wherever a password is set
  unless the app passes its own `passwordCheck`; `false` turns it off; a non-boolean stops the boot.
  `TEST_PASSWORD` (`src/testing/helpers.ts`) changed: the old one is on the common list.
- Tests: `test/user-create-command.test.ts` (11), `test/engine/common-passwords.test.ts` (5). With
  `src/` back at 346b1d2, 14 of the 16 failed.
- Gate 2026-12-06 (Windows, Node 24, framework 0.3.0 from npm): `npm ci`, `npm run ci` 3x:
  **1096 passed** each run, coverage 95.15 / 90.49 / 96.1 / 96.54, build OK.
- Version: patch (0.3.1), not minor: the additions are optional, and apps depend on `^0.3.0`,
  which would never take a 0.4.0.

# fix/vapt-config-auth: @strutvane/auth 0.3.0 (2026-12-05)

On top of `fix/api-prefix-laravel` (PR #12, included). Version **0.3.0**: changesets left pre mode
(decision #137, plain 0.x); peer, dev and `strutvane.compat` on framework `^0.3.0` / `0.3.0`
(published 2026-12-05).

- **Config loading** (`src/app-config.ts`): the provider stops the boot with
  `auth_config_not_loaded` (and the fix) when `config/auth.ts` exists but `app.settings.auth` is
  undefined; tenancy is read like the framework's ORM reads it (config tree, else
  `config/tenancy.ts`). Upgrade note in the changeset.
- **Personal access tokens on every route** (`src/identity/native.ts`, `src/token-abilities.ts`,
  `src/policy/provider.ts`): `Authorization: Bearer svp_…` authenticates as the token's user and
  never falls back to the cookie; abilities ride in `attrs.tokenAbilities` as a ceiling; tokens
  narrowed to some abilities get 403 `insufficient_token_ability` on app routes until the
  framework gate reads abilities.
- **Rate limits count in order** (`src/engine/limits/limiter.ts`, `src/identity/rate-limit.ts`):
  the first refusing key stops the count, so the per-IP refusal never reaches the per-account key.
- Mail: auth itself is unchanged; the skeleton now binds `AuthMailerToken`
  (`app/providers/auth-mail.provider.ts`).
- Tests: `test/app-config.test.ts`, `test/token-actor.test.ts`, `test/engine/limit-order.test.ts`,
  additions in `primitives`, `native-engine`, `packaging` (0.3 ranges). With `src/` swapped back to
  ee11a67, 15 of the 86 tests in the five touched suites failed (every new one).
- Gate 2026-12-05 (Windows, Node 24, framework 0.3.0 from npm): `npm ci`, then `npm run ci` 3×:
  **1080 passed** each run, coverage 95.31 / 90.59 / 96.07 / 96.70, build OK;
  `npm run test:integration` **81/81**. The installer's real-package e2e
  (create-strutvane `test/auth-features.e2e.test.ts`) passed on this branch's 0.3.0 tarball.
- Left: merge after framework 0.3.0 (done); merging stages auth 0.3.0. The designs need 0.3.0
  releases (peer `@strutvane/ui ^0.3.0`) before UI apps install on the 0.3 train.

# fix/api-prefix-laravel: auth follows the app's API prefix, `/api/auth` by default (2026-12-02)

Decision of the lead (2026-12-02): generated apps serve their API under `/api`, exactly like
Laravel (tracking issue vishwajit-vm/strutvane-skeleton#5).

- Found: auth did not hard-code `/api/v1`, but `apiBase()` (`src/provider.ts`) appended `v1`
  whenever `config/api.ts` named no `version` (and the prefix had none), so an app on `/api`
  (or with no `config/api.ts`) got auth at `/api/v1/auth`: the UI's sign-in got 404s.
- Fix: `version` defaults to none. `apiBase(undefined)` and `{ prefix: '/api' }` → `/api`;
  `{ prefix: '/api/v1' }` and `{ prefix: '/api', version: 'v1' }` → `/api/v1`.
- Tests: `test/app-provider.test.ts` now boots with NO `config/api.ts` (paths `/api/auth/*`), plus
  a test that auth answers at `/api/auth` by default and at `/api/v1/auth` only when configured
  (and never at the other one). `test/provider-v2.test.ts` AUTH-6 (no `config/api.ts`) moved to
  `/api/auth`. Other suites keep an explicit `version: 'v1'` config and still pass.
- README "URLs" and "Routes" say `/api/auth` by default. Changeset `api-prefix-laravel.md`
  (patch; pre mode untouched).
- **Also (coordinator, from a VAPT run on a fresh app):** the email-verification confirm page
  posted WITHOUT the auth prefix. The provider strips `{api}/auth` before calling the engine
  (`engineRoutes`), and `verifyPage()` built the form action from that stripped path
  (`/email/verify/...`). Fix: `createAuthHandler({ mountPath })`, set by the provider to `base`;
  the page's action is `${mountPath}${path}${query}`. Test in `app-provider.test.ts` ("VAPT
  2026-12-02"), for `/api/auth` and `/api/v1/auth`; checked that it FAILS on the old code
  (received `/email/verify/u1/h1?...`). Changeset `verify-page-mount-path.md`. The UI's own
  verify screen already posts to `{auth}/email/verify/...` (ui `account-client.test.ts`).
- Gate before the VAPT item: green, 56 files, 1055 tests, coverage 95.3/90.47/96.04/96.71.
  Gate after it: green, 56 files, 1056 tests, coverage 95.3/90.47/96.04/96.71.
- Next: merge, release in the next auth version. Generated apps don't wait for it: the installer
  writes `config/api.ts` `version: ''`, which published auth 0.2.0-next.3..5 also honours.

# NEXT: `feat/user-password-command` (@strutvane/auth 0.2.0-next.5)

Branch progress for the next session (HANDOFF §2 rule 5). Status of the whole ecosystem is in the hub's `STATE.md`. Worktree: `C:\personal_projects\strutvane\packages\_work\auth-pw` (branch `feat/user-password-command`, made from `origin/main` d8447f7 = 0.2.0-next.4).

## State on 2026-12-01 (read first)

- **Version 0.2.0-next.5** (`changeset version`, pre mode `next`, patch); npm has up to 0.2.0-next.4 (checked 2026-12-01). Pushed as a feature branch only (main is PR-only; the coordinator opens the PR). No security fix in it: safe for the public remote.
- **Why:** the 2026-12-01 demo (`npm create strutvane@latest`, create-strutvane 0.2.0-next.5, auth 0.2.0-next.4): the seeder's first admin gets a one-time password that is never shown, and the app tells the user `Set one with: node strut user:password admin@…`, a command that did not exist. Nobody could sign in.
- **Built:** `node strut auth:user:password <email>` (or `--email`), `src/commands.ts` `createUserPasswordCommand`:
  - password source in order: `--password-env <VAR>`; else a hidden prompt asked twice when stdin is a TTY (`src/hidden-prompt.ts`, raw mode, nothing echoed, always restored); else exit 2 naming `--password-env`. Never a flag, never printed or returned. `--no-interactive` never prompts.
  - the account is looked up BEFORE the prompt (unknown email: exit 3, nothing asked).
  - engine: `auth.system.setPassword({ userId, password })` (`src/engine/services/system.ts`): sign-up password rules first; revokes every session (remembered too), personal access token, reset/email link and remembered device (`removeCredentials`, its `req` is now optional), writes the hash last, lifts the password lockout, emits `password.changed` with the new `via: 'system'`, mails `password-changed` (`via: 'system'`). Keeps passkeys and TOTP.
  - admin: `IdentityAdmin.setPassword({ email, password })` (`src/admin.ts`), refusals as `IdentityAdminError('validation_failed')` with `issues` and a catalog message (`src/command-messages.ts`).
  - exit codes: 2 usage, 3 refused, 5 database, 130 Ctrl+C.
- **The installer must print `node strut auth:user:password <email>`** (create-strutvane / skeleton seeder text still says `user:password`): not changed here (other repos).
- **Findings, not changed:**
  - there is no one-time / must-change flag in the engine (forced password change is deferred, #29), so nothing to clear;
  - sign-up, `auth:user:create` and this command accept common passwords like `password1234` unless the app configures `passwordCheck` (the engine's default check is none), while `createFirstAdmin` refuses them with its own list. Same policy as sign-up, as asked; worth a decision.

## Tests (all new; checked against the old code: with src/ swapped back to d8447f7, 30 of the 58 tests in the 4 unit files below failed, every new one)

- `test/engine/system-password.test.ts` (memory, SQLite, PGlite): sets the password; signs out the browser AND a remembered session; revokes the token; keeps the passkey; old password refused, new one signs in; `password.changed` `via: 'system'`, no actor; mail lists what went; no secret in events, mail or logs. Refusals (too short, too long, breached via an injected check, missing, non-string) change nothing. Unknown/malformed ids: `not-found`. Lockout lifted.
- `test/engine/recovery-credentials.test.ts`: new row "set by an operator": sessions and tokens removed, passkeys and TOTP kept.
- `test/hidden-prompt.test.ts` (fake TTY): no echo, `\r` and `\n`, Backspace, escape sequences, Ctrl+C / Ctrl+D / end / error cancel, raw mode always restored, listeners removed, non-TTY refused, a failing `setRawMode` cleans up.
- `test/user-password-command.test.ts` (skeleton `defineConfig` files, SQLite): `--password-env` (sessions + token revoked, sign-in with new password ok, old refused, nothing printed), `--email`, TTY prompt (asked twice, nothing echoed, terminal restored), mismatch (exit 3, nothing changed), empty entry (exit 3), Ctrl+C (130), too short / too long (exit 3, message names the bound), unknown email (exit 3, never prompted), usage (no email, empty variable, no TTY, `--no-interactive`: exit 2), memory app (exit 3), the help shape (no password flag).
- `test/app-database.test.ts`: the demo, exactly: skeleton SQLite app, `createFirstAdmin` with an unseen one-time password, `auth:user:password`, then sign-in as `admin`.
- `test/integration/skeleton-config.test.ts` (PostgreSQL 18): sign in, `auth:user:password`, the old session cookie no longer resolves an actor, old password 401, new password 200.

## Results (2026-12-01, Windows 11, Node 24; agent-reported until the coordinator re-runs them)

- `npm ci`: OK (on the worktree at d8447f7).
- `npm run ci` 3× in a row: **green 3/3**, each 56 files / **1054 tests** passed; coverage statements 95.3 %, branches 90.47 %, functions 96.04 %, lines 96.71 %; lint: the one pre-existing info (`commands.ts` template literal); build OK. 225 s, 198 s, 142 s.
- `npm run test:integration` (Docker, once): **7 files / 81 tests passed**; no `sv-auth-it-*` container left.
- Not run: `npm run test:perf`, publint/attw (CI runs them).

## Next

1. Coordinator: re-run `npm ci` + `npm run ci` 3× and `npm run test:integration`; open the PR to auth `main` (release-enabled: merging stages 0.2.0-next.5; the lead approves on npm with 2FA).
2. Skeleton / create-strutvane: print `node strut auth:user:password <email>` instead of `user:password`, and depend on auth 0.2.0-next.5.
3. Decide whether sign-up (and so `auth:user:create` / `auth:user:password`) should refuse the common-password list by default, like `createFirstAdmin`.

## How to verify

```bash
npm ci
npm run ci                      # 3x in a row
npm run test:integration        # Docker
```

## Previous branch: `fix/app-database-detection` (merged into main as d8447f7; released as 0.2.0-next.4)

Branch progress for the next session (HANDOFF §2 rule 5). Status of the whole ecosystem is in the hub's `STATE.md`. Worktree: `C:personal_projectsstrutvanepackages_workauth-db` (branch `fix/app-database-detection`, made from `origin/main` e147703 = 0.2.0-next.3).

## State on 2026-11-30 (read first)

- **Commit `000a19d`** (fix + `changeset version`). **Version 0.2.0-next.4** (`changeset version`, pre mode `next`, patch); npm has up to 0.2.0-next.3 (checked 2026-11-30). Not pushed (main is PR-only; the coordinator opens the PR). No security fix in it: safe for the public remote.
- **Fixes:** a new app from the skeleton with sign-in could not create an account. The skeleton's integration suite against the published framework 0.2.0-next.4 + auth 0.2.0-next.3 failed 2 of 12: `node strut auth:user:create` exited 3 ("This app keeps accounts in memory …"), then sign-in answered 401.
- **Root cause (auth only; the framework is fine):**
  - the skeleton's `config/app.ts` / `config/database.ts` default-export the framework's `defineConfig((env) => …)` (framework `src/foundation/config.ts:39`, returns `{ build }`, since 0.2.0-next.0). `loadAuthProject` (`src/admin.ts`, old lines 71-95) read the default export as a plain object, so `database.default` was `undefined` and `createAppIdentity` (`src/identity/app-identity.ts`, old lines 296-303) fell back to memory. Seeders and every `auth:*` / `tenant:*` command go through it.
  - second defect of the same class (PostgreSQL, also in the booted provider): v2 apps never bind `DatabaseToken` (only the legacy `frameworkProvider` does, framework `src/provider.ts:50`; the v2 Application binds `DatabaseConnectionToken`, `src/foundation/application.ts:948`), so auth opened its own pool with `poolOptionsFrom`, which reads only a `connection` object: the flat skeleton section (and `DB_PASSWORD`, which the framework keeps out of the config tree, `src/foundation/database.ts:56`) gave a pool with default host/user/database.
  - auth's own tests wrote plain-object config files (`export default { default: 'sqlite', … }`), so they never saw a `defineConfig` file. The old framework dev copy (0.2.0-next.2) was not the cause (it has the same `defineConfig`).
- **Fix:**
  - `src/admin.ts` `loadConfigFile`: a `{ build }` definition is built with the framework's own `Env` (root export, present from 0.2.0-next.0), as the app builds it. Problems on keys auth reads (every key of `database`, `APP_URL`/`APP_ENV` of `app`) fail closed with the keys named (`IdentitySetupError`, exit 3). `AuthProject.environment` is new.
  - new `src/identity/app-database.ts`: the flat section + environment → the framework's own `databaseSettings` (`@strutvane/framework/database`, present from 0.2.0-next.0, loaded lazily): engine, SQLite file, PostgreSQL host/port/db/user, `DB_PASSWORD`/`DB_URL` from the environment, `test_database` under `APP_ENV=testing`, the framework's TLS rules (plaintext to another machine refused in production with 0.2.0-next.4); `poolOptionsFromSettings` mirrors the framework's pg mapping.
  - `createAppIdentity` uses it for the flat shape (no `connection` object); the older `connection` shape is unchanged. New option `environment` (the provider passes `config/app.ts` `env`). `postgresql` is accepted as an engine name.
  - `IdentitySetupError` moved to `src/identity/identity-setup-error.ts` (still exported from `app-identity.ts` and `/admin`; avoids a cycle).
  - framework dev dependency **0.2.0-next.4** (npm `latest`, what new apps get); `test/packaging.test.ts` follows.
- **Not done / follow-ups:**
  - In a v2 app on PostgreSQL auth still opens its own small pool (max 5) instead of sharing the framework's `DatabaseConnectionToken` connection; sharing needs a `Connection` → `PostgresClient` adapter (raw `$n` SQL through `Connection.run` and its tenant guard): not attempted here.
  - `loadAuthProject` loads `.env` with `process.loadEnvFile` (a UTF-8 BOM would hide the first key; the framework strips it). Pre-existing.

## Tests (each failed on the old code; checked by swapping the four old src files back, then restoring)

- `test/app-database.test.ts` (9 tests, the skeleton's config files verbatim in `test/support/skeleton-config.ts`, from skeleton release/0.2 123dcaf): SQLite `auth:user:create` persists (the exact production message before the fix); `loadAuthProject` builds the files; `DB_TEST_DATABASE` under testing; PostgreSQL CLI and provider connect with the right user/database/`DB_PASSWORD` (a recording fake server that reads the startup message and the cleartext password); SQLite provider; settings mapping (config over env, DB_URL, TLS); bad `DB_*` values fail closed without echoing secrets; bad `DB_CONNECTION` stops the CLI. Old code: 7 of 9 failed (the 2 that passed: the SQLite provider path, which worked, and the pure mapping test).
- `test/integration/skeleton-config.test.ts` (Docker, PostgreSQL 18): skeleton config files + `.env` → `auth:migration`, migrate, `auth:user:create` writes the row, the booted provider signs in (200). Old code: 2 of 2 failed.

## Results (2026-11-30, Windows 11, Node 24.21, framework dev copy 0.2.0-next.4; agent-reported until the coordinator re-runs them)

- `npm ci`: OK (after the dev dependency bump the lockfile was written by `npm install`; `npm ci` re-run on it before the commit: OK).
- `npm run ci` 3× in a row: **green 3/3**, each 53 files / **1016 tests** passed; coverage statements 95.28 %, branches 90.47 %, functions 96.07 %, lines 96.65 %; lint: the one pre-existing info (`commands.ts` template literal); build OK. ~120 s each.
- `npm run test:integration` (Docker, once): **7 files / 80 tests passed** (including the new `skeleton-config`); no `sv-auth-it-*` container left.
- **Skeleton repro** (`packages/skeleton`, release/0.2 123dcaf, clean): `STRUT_FRAMEWORK_TARBALL=…/_packs/strutvane-framework-0.2.0-next.4.tgz STRUT_AUTH_TARBALL=<npm pack of this branch, strutvane-auth-0.2.0-next.4.tgz> npx vitest run test/integration.test.ts` → **12/12 passed** (was 10/12 with the published auth 0.2.0-next.3).
- Not run: `npm run test:perf`, publint/attw (CI runs them).

## Next

1. Coordinator: re-run `npm ci` + `npm run ci` 3× and `npm run test:integration`; push the branch and open the PR to auth `main` (release-enabled: merging stages 0.2.0-next.4; the lead approves on npm with 2FA).
2. Then the skeleton (and create-strutvane, if it pins auth) can depend on auth 0.2.0-next.4; re-run the skeleton integration against the published tarballs.
3. Follow-up (not blocking): share the framework's `DatabaseConnectionToken` connection on PostgreSQL instead of auth's own pool (see "Not done" above).
4. Still open from 0.2.0-next.3: the lead's decision on `passwords.keepSecondFactorsOnChange`; dependents' items listed in the previous branch's "Next" below.

## Previous branch: `release/0.2.0-next.3` (merged into main as e147703; released as 0.2.0-next.3)

### State then (2026-11-30)

- **Version 0.2.0-next.3** (`changeset version`, pre mode `next`); npm has up to 0.2.0-next.2 (checked 2026-11-30). Not pushed, not staged, not released. **This branch holds unreleased security fixes: it is not on the public remote; back it up only to the private repo** (`scripts/backup-private.mjs`) until 0.2.0-next.3 is released.
- **Fixes issue #5** (vishwajit-vm/strutvane-auth#5): an app rendered from the skeleton with sign-in on failed to boot on 0.2.0-next.2 with `app/policies/user.policy.ts must default-export definePolicy(...)`.
- **Commits on this branch** (all signed off; `identity-check` exit 0 before each):
  - `be131a8` merge of `origin/fix/demo` (b732d6d, demo blockers AUTH-2/3/4/6). `origin/main` (1c4029e) was already an ancestor, so it needed no merge.
  - `7b6a4b2` the issue #5 test (the skeleton's exact `user.policy.ts`), framework dev dependency `0.2.0-next.2`, the changeset, CLAUDE.md.
  - `b3bcc2d` `chore(release): @strutvane/auth@0.2.0-next.3`.
  - `98f1b86` the packaging test follows the dev dependency.
  - plus the commit that writes this file.
- **Merge decision (one conflicted file):** `src/policy/roles.ts`, module docs only. Kept `fix/hardening-2`'s platform/tenant role-scope rules in full (no scope = platform role, `owner` the reserved tenant role, `'any'` reaches only `tenantId` data inside a tenant) and added fix/demo's int4 `ownerId` sentence. The code merged cleanly: `ACTOR_ID_TYPES` (text, uuid, int4) replaces `ID_TYPES`, and the hardening's `'any'`-inside-a-tenant check stays. No security check was weakened.

### What fix/demo brought in

- **Both policy styles in `app/policies`** (`src/policy/discover.ts`): framework policies (a class or object with `viewAny`/`view`/`create`/`update`/`delete`/`before`, the skeleton style) are left to the framework's gate; `definePolicy(...)` files are compiled by auth; anything else fails the boot with `invalid_policy_file` (a `BootError` naming the fix).
- **`node strut install:auth`** (`src/install.ts`, `commands.ts`): registers the provider in `bootstrap/providers.ts` through the framework's `createAppPatcher` (framework 0.2.0-next.2+; an older one gets the lines printed, exit 3), copies the migrations (now including `auth_locks`), writes `config/auth.ts` if missing (every feature explicit, so it agrees with "features default to off").
- **Integer ids** (`bind.ts` `actorIdFor`, `ACTOR_ID_TYPES`; `builder.ts` `IntExpr`): `actor.id` compares with `int4` columns as the canonical integer it spells, otherwise it never matches.
- **`apiBase`** keeps a prefix that already ends in a version; **APP_ENV=testing** in-process requests count as loopback for the per-IP limits (no warning); every other environment still warns.

### Tests for issue #5

- `test/app-provider.test.ts` "issue #5: the skeleton user policy, byte for byte, …": a verbatim copy of skeleton `template/app/policies/user.policy.ts` (branch release/0.2, 123dcaf: TypeScript, type-only imports, the model file deliberately absent) next to a `definePolicy` file. `loadPolicies` returns only the definePolicy one and reports the class; the provider boots and still enforces the definePolicy rules (admin create allowed, member create refused, member view allowed); auth denies `user.view` (the framework's class decides).
- fix/demo's AUTH-3 test (class default export, named `PostPolicy`, object policy and definePolicy together) and the `invalid_policy_file` test.

### Results (2026-11-30, Windows, Node 24, tree at 98f1b86; agent-reported until the coordinator re-runs them)

- `npm ci`: OK (14 min; the machine was loaded by a framework gate running at the same time).
- `npm run ci` 3× in a row: **green 3/3**, each 52 files / **1007 tests** passed; coverage statements 95.17 %, branches 90.51 %, functions 96.18 %, lines 96.45 %; lint: the one pre-existing info (`commands.ts` template literal); build OK. Run times 133 s, 118 s, 119 s.
  - The first attempt was red on 1 test: `test/packaging.test.ts` pinned the framework dev copy to `0.2.0-next.1`. Fixed in 98f1b86, then the 3 runs above.
- Integration (`npm run test:integration`, Docker, once): **6 files / 78 tests passed** (now including fix/demo's `integer-ids` on PostgreSQL 18); no `sv-auth-it-*` container left afterwards.
- Under heavy machine load, one test (`app-provider` "a self-made tenant owner never gets a grant…": sign-up + team, scrypt) once exceeded its 30 s timeout in a partial run before the gate; it passed alone with a longer timeout and in all 3 gate runs. Flaky only under load.
- Not run this time: `npm run test:perf`, publint/attw (CI runs them).

### Framework versions

- Nothing here needs framework 0.2.0-next.3/next.4. The dev dependency is the published `0.2.0-next.2` (2026-11-20). `install:auth`'s automatic provider registration needs the framework's `createAppPatcher` (0.2.0-next.2+); the peer range still allows next.0/next.1, where it prints the two lines instead.

### From `fix/hardening-2` (security round 2, items 1–5)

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

#### Results then (2026-11-27, on the then-uncommitted tree; agent-reported)

- `npm ci`: OK.
- `npm run ci` 3× in a row: **green 3/3**, each 50 files / 962 tests passed; coverage statements 95.2 %, branches 90.5 %, functions 96.3 %, lines 96.5 % (thresholds 90/85/90/90). Lint: one pre-existing info (template literal in `commands.ts`), no errors.
- Integration (`npm run test:integration`, Docker, once): **5 files / 70 tests passed** (PostgreSQL 18.7, MySQL 8.4, MariaDB 11.4); every `sv-auth-it-*` container was removed afterwards (`docker ps -a` shows none).
- `npm run test:perf`: 3 passed (equal-work timing, z < 4.5 for all three flows).
- Regression checks against the previous code (files swapped back temporarily, then restored):
  - timing test with the old `password-reset.ts`: **fails**, z = 6.64;
  - MySQL/MariaDB race with the old `first-admin.ts`: **fails** 5 of 6 (MySQL REPEATABLE READ: deadlock error instead of `first_admin_exists`; MySQL READ COMMITTED: 3 of 8 runs created an admin; MariaDB REPEATABLE READ failed; MariaDB READ COMMITTED happened to pass).

#### Failures seen on the way then (fixed)

- A full parallel run with the statistical timing test inside the unit suite made unrelated PGlite tests time out (30 s) under load: moved the timing test to `*.perf.test.ts`.
- Tests that read the new account right after `register` needed `await h.auth.idle()` (the account is now written after the answer).

### Half-done / not done

- **Not pushed** (private until released; see the top).
- **Integer ids:** `actorIdFor` binds int4 only (up to 2^31-1). The skeleton's `users.id` is BIGINT: an id past 2^31-1 never matches an owner rule (fails closed, but such a user would see none of their own rows). Needs an `int8` column type in the policy schema.
- fix/demo was a WIP branch (its README step was marked "in progress"); the README now documents `install:auth`, both policy styles and integer keys. Reread it once before the release.
- **Awaiting the lead:** default of `passwords.keepSecondFactorsOnChange` (keep or remove passkeys and TOTP on a password change in settings).
- **User deletion hook** matches the resource named `User` (or permission type `user`); an app with a differently named users model is not covered. Not exercised end to end through the framework's CRUD `DELETE` (unit-tested with the framework's real hook registry and transactions). A soft delete also triggers it (sessions end; the row stays).
- The mailed verification URL is `{appUrl}/email/verify/…` while the engine serves `{api}/auth/email/verify/…` (an existing gap, not changed here): the UI page at that URL must POST to the API (or link to the engine's GET page).
- Registration with verification now creates the account after the answer; a storage failure there is only logged (the answer was already `verification-sent`).

### Next

1. Coordinator re-runs `npm ci` + `npm run ci` 3× and `npm run test:integration` on this branch.
2. Lead: decide `passwords.keepSecondFactorsOnChange` (still open; default `true`).
3. Merge `release/0.2.0-next.3` into auth `main` (release-enabled: the push stages 0.2.0-next.3; the lead approves on npm with 2FA). It reaches the public remote only as that release. Then close issue #5, and retire `fix/demo` and `fix/hardening-2` once merged.
4. Dependents (unchanged from the hardening round):
   - **@strutvane/ui**: "leave impersonation" signs out; the verify-email page must POST; token creation and passkey registration may answer `password_confirmation_required`.
   - **mail templates**: render `removed` in `password-changed` and the new `credentials-removed` kind.
   - **skeleton / create-strutvane**: `node strut auth:migration` (or `install:auth`) must copy the new `auth_locks` migration; APP_URL must be https outside localhost. The skeleton keeps its class `UserPolicy`.

### How to verify

```bash
npm ci
npm run ci                      # 3x in a row
npm run test:integration        # Docker: postgres:18.7-alpine, mysql:8.4, mariadb:11.4 (removed after)
npm run test:perf               # timing tests, on a quiet machine
```
