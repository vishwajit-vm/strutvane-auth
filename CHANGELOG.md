# @strutvane/auth

## 0.5.12

### Patch Changes

- d0f9746: The npm package now includes CHANGELOG.md, so the upgrade steps for each version can be read in `node_modules` and on npmjs.com (strutvane-tooling#25).

## 0.5.11

### Patch Changes

- 843f4e1: Accepts @strutvane/framework 0.8: the peer range and `strutvane.compat` add `^0.8.0` (now `^0.5.6 || ^0.6.0 || ^0.7.0 || ^0.8.0`), so the package installs next to framework 0.8.0 and the 0.8 CLI loads it. The lower bound is unchanged.

## 0.5.10

### Patch Changes

- ae90b86: Accepts @strutvane/framework 0.7: the peer range and `strutvane.compat` become `^0.5.6 || ^0.6.0 || ^0.7.0`, so the package installs next to framework 0.7.0 and the 0.7 CLI loads it. The lower bound is unchanged.

## 0.5.9

### Patch Changes

- 32dbf58: Accepts `@strutvane/framework` 0.6 as well as 0.5 (peer and `strutvane.compat` `^0.5.6 || ^0.6.0`). Framework 0.6.0 is npm's `latest`, and auth 0.5.8's `^0.5.6` refused it, so installing both failed with ERESOLVE. The tests now run against framework 0.6.0 (and mysql2 3.27.0, the framework's peer floor). The lockstep 0.6.0 core-train release follows separately.
  
  On framework 0.6, auth's own MySQL/MariaDB connection now reads `DB_SERVER_PUBLIC_KEY` and `DB_ALLOW_PUBLIC_KEY_RETRIEVAL` from the app's environment, like the framework does (RFC-0007 amendment 1): an app that signs in to MySQL 8 without TLS with a pinned server key, or with key retrieval allowed, no longer boots with auth's connection refused. TLS (`DB_SSLMODE`) remains the recommended setup and is passed through unchanged. On framework 0.5 both keys are ignored, as before.

## 0.5.8

### Patch Changes

- 9f637d4: MySQL and MariaDB: every other store transaction that the database picks as a deadlock victim is now retried too, instead of answering 500 (#40).
  
  - **What changed.** 0.5.6 retried the two guards (#38). Now the store's remaining transactions run the same way: taking a single-use secret (`consumeOneTime`, `consumeInvitation`), replacing a user's roles or recovery codes (`setUserRoles`, `replaceRecoveryCodes`), creating a team (`createTeam`), renaming a team role (`renameTeamRole`) and the shared rate-limit counter (`increment`). Raising a user's credentials epoch (`bumpCredentialsEpoch`, 0.5.7) runs in the same helper too, although on its own it holds one row lock and is not picked as a victim. When InnoDB rolls one back with `ER_LOCK_DEADLOCK` (1213), the whole transaction runs again: at most four attempts with a short random pause, then the error is thrown (fail closed: nothing changed).
  - **Why a retry is safe.** Each of these writes only its own rows and sends nothing (no event, mail or log) before it commits, and decides only from its arguments and the rows it reads inside the attempt. The deadlock rolls back everything the attempt did, so a retry never applies a write twice: a secret is still handed out at most once, a counter still counts each call once, a role or code replacement still leaves exactly the new set, and a team whose id or owner row the other writer took answers `false` as before.
  - **Same limits as the guards.** A lock wait timeout (1205) is not retried, and inside your own app transaction nothing is retried (the deadlock has already rolled back the whole outer transaction): call these outside one, or retry your whole transaction.
  - `createFirstAdmin` is not retried: it runs once from a seeder, and a deadlock there changes nothing; run `db:seed` again.
  - Tested on real MySQL 8.4 and MariaDB 11.4 by forcing a deadlock for each transaction, with the other writer rolling back and committing.

## 0.5.7

### Patch Changes

- a9fac41: Auth kits (RFC-0030): pick `api`, `headless`, `basic` or `full` (default) and switch later.
  
  - `@strutvane/auth/kits`: the kit → switch table as data (`AUTH_KITS`, `kitFeatures`, `planKitSwitch`, `kitsMatching`), for the installer and tools.
  - `node strut auth:kit [kit]`: shows the current kit, or switches. Upgrades write the switches and copy missing migrations. Downgrades fail closed: they count what is affected first, refuse when teams exist or an account would lose its only way in, revoke API tokens when they turn off, keep two-factor secrets and passkeys, and need `--confirm` (or a typed confirmation). `--pretend` and `--reset-custom`. Idempotent.
  - `install:auth --kit <kit>` writes a new `config/auth.ts` for that kit.
  - `GET {api}/auth/features`: public booleans for `@strutvane/ui` (plus a recovery hint in local development).
  - New switches: `features.browserSessions` (the sessions routes, on by default) and `features.screens` (read by ui).
  - `features.passkeys` without a `passkeys` block no longer fails the boot: the relying party comes from `APP_URL`.
- 86e7fdb: `node strut auth:recover` (RFC-0030 §5): account recovery from the server's terminal. Lists the platform admins (global role `admin`) or a team's owners (`--team`), resets a password (hidden prompt, `--password-env` or `--password-stdin`; never a flag), creates an admin, removes an account's two-factor, recovery codes and passkeys so it enrolls again (refused if it would leave no way in), or signs it out of every session and API token. It names the database and `APP_ENV`, shows the plan and asks to confirm (`--yes` outside a terminal), prints stored values with control characters replaced, and writes an audit record to `storage/logs/auth_audit.log` and the app's log. New engine pieces: `auth.system.usersWithRole`, `accountSecurity`, `resetSecondFactors` and `signOutEverywhere`, `IdentityAdmin.recovery()`, and an optional `AuthStore.listUserIdsWithRole` on every bundled store (a custom store without it still compiles; only the admin list is unavailable). `auth:user:create` and `auth:user:password` now share one password-source helper with it (no change in behaviour).
  
  Admin commands notify the owner: `auth:recover` and `auth:user:password` boot the app for its mailer and event bus (one shared helper with the app's provider, `identity/app-ports.ts`), so the owner gets the usual mail and the app's listeners see the revocation events; without a mailer the command says nobody was mailed. `auth:recover` refuses to run as root unless `--allow-root`, and `--password-stdin` waits at most 30 seconds.
  
  Credentials epoch checked on every request: password changes and resets, second-factor resets and sign-out everywhere raise a per-user `credentials_epoch`; sessions and API tokens issued under an earlier epoch stop working. New migration `add_credentials_epoch_columns` (run `node strut auth:migration` and `node strut migrate`); without it revocation works as before. `AuthStore` gains an optional `bumpCredentialsEpoch` and optional `credentialsEpoch` fields on user, session and token records (custom stores still compile).
  
  Hardening: a second-factor reset also ends pending enrollments (a TOTP secret not yet confirmed, outstanding passkey registration challenges), and an enrollment request still running when credentials are revoked is taken back when it finishes (TOTP setup and confirmation, recovery codes, passkey registration; its session is gone, so it fails `unauthenticated`; a passkey taken back after a revocation also signs the account out again). Every command that opens the app's database (`auth:user:create`, `auth:user:password`, `auth:token:create`, `auth:token:list`, `auth:token:revoke`, `tenant:create`, `tenant:member:add`, `auth:recover`) refuses to run as root unless `--allow-root`, through one shared check. `--password-env` refuses a variable name that one of the project's `.env` files (`.env`, `.env.*`) also defines (file names in any case; on Windows variable names in any case too), because the CLI loads those files into the environment. The `auth:recover` audit file is written by the framework's log driver; auth opens no file itself.

## 0.5.6

### Patch Changes

- ab92a77: MySQL and MariaDB: a passkey removal or a team role change that the database picks as a deadlock victim is now retried instead of answering 500 (#38).
  
  - **What changed.** The two checks that must not be skipped, "the team keeps an owner" (`changeMemberRole`, removing a member) and "the user keeps a way to sign in" (`deletePasskeyKeepingSignIn`), already decided from rows they lock. When two writers lock the same rows in opposite orders, InnoDB rolls one of them back with `ER_LOCK_DEADLOCK` (1213). The check then failed with a server error. Now the whole transaction runs again, as on PostgreSQL since 0.5.5: at most four attempts with a short random pause, every row locked and read again, so the retry decides from what the other writer committed. After the fourth attempt the error is thrown (fail closed: nothing was changed).
  - **Not retried: a lock wait timeout** (`ER_LOCK_WAIT_TIMEOUT`, 1205). By default InnoDB rolls back only the waiting statement then, not the transaction, and the other writer has held the lock for `innodb_lock_wait_timeout` (50 s by default), so a retry would most likely wait that long again. It fails at once, as before, and changes nothing.
  - **Call these checks outside your own transaction.** A deadlock rolls back the whole outer transaction, so inside one a retry cannot help: the MySQL store runs the check once and the error goes up. Your app must then stop writing in that transaction and retry the whole of it, on `ER_LOCK_DEADLOCK` (1213) or `ER_SP_DOES_NOT_EXIST` (1305). Until framework#65 is fixed, the second is what surfaces: the framework's savepoint rollback fails after the deadlock. Open transactions with `db.transaction()`, never a raw `BEGIN` under `db.session()`. The store port's TSDoc says so.
  - Tested on real MySQL 8.4 and MariaDB 11.4 by forcing the deadlock: the check is retried on a one-connection pool, succeeds or refuses from the new rows, and never leaves a team without an owner or a user without a passkey.

## 0.5.5

### Patch Changes

- Removing a passkey keeps a way to sign in (#35), and a session sign-in method this version does not know no longer fails to load (#36).
  
  - **Keep a way to sign in (#35).** `DELETE {api}/auth/user/passkeys/:id` is refused with 409 `last_sign_in_method` ("Add another way to sign in before removing this one"), removing nothing, when the passkey is the account's last way to sign in: no password and no other passkey. A password counts only while password sign-in is on. With email links on, every account keeps that way in, so the guard does not apply. A password reset by email is recovery, not a way in.
  - **Atomic.** The check and the delete are one store operation, `AuthStore.deletePasskeyKeepingSignIn(userId, id, counted, options?)`, under one per-user lock: the user's `users` row, then the user's passkey rows it decides from (`SELECT … FOR UPDATE` on PostgreSQL, MySQL and MariaDB; the write lock on SQLite). Two removals at once can no longer both pass the check and leave zero passkeys.
  - **Removal checks now lock the rows they read at every isolation level.** On PostgreSQL the passkey check and the existing last-owner check of a team (`changeMemberRole`, removing a member) decide from rows they lock, so they also hold when the database's default isolation is set to REPEATABLE READ or SERIALIZABLE. There, a check that would act on outdated rows is retried a few times and then fails with the database's error (fail closed). Tested on a real PostgreSQL at all three levels. MySQL and MariaDB already decided from locked rows.
  - **Operators.** New `auth.system.removePasskey({ userId, passkeyId, allowLastSignInMethod? })` answers `'ok' | 'ok-last' | 'not-found' | 'last-sign-in-method'`. It goes through the same locked operation either way. By default it keeps a way in; only an explicit `allowLastSignInMethod: true` removes the last one, for a lost or compromised device, and then answers `'ok-last'` so the operator knows to give the user a way back (`node strut auth:user:password`). Deleting a user (`forgetUser`) and a password reset still remove passkeys without the guard, as before (documented as the two deliberate exceptions on the store port).
  - **Custom stores.** `deletePasskeyKeepingSignIn` is optional on the `AuthStore` port in 0.5.x, so a custom store written for 0.5.4 still compiles. Without it the engine fails closed: every passkey removal a user asks for is refused with `last_sign_in_method`, and the store is named in one warning. An operator's explicit `allowLastSignInMethod: true` still removes (answered `'ok-last'`, as it could not be checked). Implement the method (the store contract in `test/support/store-contract.ts` shows what it must do); a later minor version may make it required.
  - **Error code.** Over the identity contract (`createAppIdentity`) `last_sign_in_method` answers as `validation_failed`, like `last_admin`: the contract has no conflict code. The engine's own routes answer 409 `last_sign_in_method`.
  - **Unknown session methods (#36).** A session row whose `method` this version does not know (written by a newer auth, then rolled back) now reads as `'unknown'` instead of throwing, so those sessions keep working instead of failing with a server error. `'unknown'` is never treated as a known method: nothing grants, skips or shortens a check because of it. The SQL stores log one warning per unknown value through the framework logger (never `console`). A session made from it (a second factor completing, impersonation) keeps the stored value, never the literal `'unknown'`, so the newer version reads it again after an upgrade. An unknown session `state` still fails closed.
  - New store options `{ logger }` on `sqliteAuthStore`, `postgresAuthStore`, `mysqlAuthStore` and `memoryAuthStore` (the app provider passes the framework logger).

  **Type changes** (a patch, but code that matches exhaustively over these may need a new case):

  - `SessionMethod = LoginMethod | 'unknown'` (new): `AuthState.session.method`, `SessionView.method`, `SessionRecord.method` and the `login` event's `method` are now `SessionMethod`. Code that switches over them must handle `'unknown'`.
  - `AuthErrorCode` gains `'last_sign_in_method'`.
  - New `SignInCredential`, `PasskeyRemoval`, `PasskeyRemovalOptions`; `SessionRecord.storedMethod?` (optional).

## 0.5.4

### Patch Changes

- b69c1c0: Tenant wildcards and `{ own: true }` grants now reach generated resources in teams apps (acceptance B-02, auth half; RFC-0027).
  
  - **The role map reads the framework's resource catalog.** A resource with no policy file used to have no known schema, so inside a team the `owner`'s `'*'` and a member's `'*.view'` never reached it, and `{ own: true }` never matched. On framework 0.5.6+, and only when the app opts in with `generatedResources: 'role-map'` in `config/auth.ts`, the provider reads each such resource's tenant and owner columns from the framework's `ResourceCatalogToken`, lazily, so they apply. Without the opt-in (unset, `'admin-only'`, anything else) auth never reads the catalog, so nothing new opens, not even through `permissions.can()` in hand-written routes. The owner column is inferred by the framework (`owner_id`, else `user_id` referencing `users`): run `node strut permissions` before opting in. A policy's schema and an explicit `schemas` entry still win. New `createPermissionProvider` option `catalog`.
  - **Fail closed.** The catalog's answer is checked, not trusted:
    - a description of another resource is ignored, and so is one of an identity, tenancy, audit or framework table or resource type (`users`, `sessions`, `teams`, any `team_*` table, tokens, roles and permissions, the deprecated Better Auth tables), by table name and by type;
    - a tenant column must be a listed text or uuid column, else the resource counts as platform-wide, so tenant wildcards never reach it;
    - an owner column must be a listed text, uuid or integer column;
    - integer ids past 2^31-1, row values of the wrong type and non-UUID actor ids on a uuid owner column never match. They are refused, not answered with a server error.
  - **Needs `@strutvane/framework` 0.5.6 or newer.** The peer dependency and `strutvane.compat` are now `^0.5.6`: auth imports `ResourceCatalogToken` and the `ResourceCatalog` contract, which 0.5.6 introduced. Upgrade the framework to 0.5.6 together with auth. Where nothing is bound under the token (the framework's v1 runtime), resources without a policy behave exactly as before.
  - `defineAuthConfig` accepts `generatedResources: 'admin-only' | 'role-map'`. The framework reads it, and auth reads the catalog only when it is exactly `'role-map'`.
  - Auth's own database connection now also passes `DB_CLIENT_CHECK_INTERVAL_MS` and `DB_RELEASE_CEILING_MS` from the app's `.env`. The framework has read both since 0.5.1; before, auth dropped them when they were set only in `.env`.

## 0.5.3

### Patch Changes

- Teams and API tokens work end to end in a teams app (acceptance run of 2026-12-15).
  
  - **Pending invitations (B-05).** A team's owners can list (`GET {api}/auth/teams/:team/invitations`, never the tokens, expired ones left out) and withdraw (`DELETE {api}/auth/teams/:team/invitations/:id`) pending invitations. Withdrawing is single use and emits `tenant.invitation.revoked`; another team's invitation id answers 404.
  - **The invitation link works in every app (B-06).** The mail now links to `{api}/auth/team-invitations/<token>`, a page served by auth itself: opening it only shows a page (mail scanners open every link); a signed-in invitee gets one button that accepts. Scripts can `POST` the same URL. `links.invitationPath` in `config/auth.ts` points the mail at a screen of your own instead (a plain path on the app).
  - **One error shape (B-07).** Every auth answer is now an RFC 9457 problem in the framework's shape: `type` URI, catalog title, `status`, `code`, `instance`, `issues` + `fieldErrors`, and `traceId` when the framework passes the request id. Auth's own codes (`weak_password`, `last_admin`, …) are registered with titles. A problem never echoes an invitation token from the path.
  - **Team commands are listed in a teams app (B-08).** `node strut list` shows `tenant:create` and `tenant:member:add` when `config/tenancy.ts` says `enabled: true` (read as text, never run).
  - **Team API details (B-09).** `POST {api}/auth/teams` takes `slug`; the last-owner problem's title says owner (the code stays `last_admin`, a stable code); `auth:user:create` in a teams app says when the new account is in no team yet.
  - **A first API token from the command line (B-16).** `node strut auth:token:create <email> --name <name> [--ability <pattern>]… [--expires-in-days N] [--team <slug>]` prints a personal access token once (same rules as the settings route), `auth:token:list <email>` lists them (never a secret) and `auth:token:revoke <email> <id>` revokes one. The admin API has `createToken`, `listTokens` and `revokeToken`.
  - **API tokens can reach one team's data, when bound to it (B-19).** Team access is opt-in per token: `auth:token:create <email> --name <name> --team <slug|id>` (or `createToken({ team })` in the admin API, `auth.system.createToken({ teamId })` in the engine) binds a new token to one team the account belongs to; creating one for a team the account is not in is refused. A bound token acts in that team only (`X-Tenant-Id` is optional; any other team is refused with 403), with the membership's role only, and only through the membership it was bound through (checked on every request). When that membership ends (removed by an owner, left, or `auth.system.removeMember`) the account's tokens bound to that team are deleted with it, in the same transaction; a member added back needs a new token, and an old one stays refused. A token bound to a team never gets platform roles, also if the app later turns teams off. A token cannot manage members or invitations. Tokens are bound only from the command line or the admin API; the settings route still makes unbound ones.
  - **Upgrading: existing tokens keep their old access.** Every token made before 0.5.3, and every unbound one, reaches no team: with a team named in `X-Tenant-Id` it is refused (403), without one it works outside any team as before. Binding needs the new nullable columns `personal_access_tokens.team_id` and `team_member_seq`: run `node strut auth:migration`, then `node strut migrate` (until then everything else keeps working, and `--team` says which commands to run).
  - **One tenant header.** `config/tenancy.ts` can name the tenant header (`header`, default `X-Tenant-Id`); the header resolver and a token's team both read that one name. A value that is not a plain header name (letters, digits and `-`), or that names a header HTTP, proxies or the framework already use (`Authorization`, `Cookie`, `Host`, `X-Forwarded-*`, `Content-*`, …), stops the boot with the fix.
  - **Engine-only token attributes.** `tokenAbilities` and `tokenTeam` on an actor are always set by the engine: an app's `actorAttributes` can no longer set them, on token or session actors (native engine and the deprecated Better Auth adapter).
  - Token names refuse control characters and bidirectional overrides. Auth's own logs never print an invitation token from the path; the README says how to keep it out of proxy logs.

## 0.5.2

### Patch Changes

- `tenant:create` and `tenant:member:add` no longer show up in an app created with teams off (N-17). Both are hidden from `node strut list` (still runnable, still in `node strut help <name>`, whose text now says they are for teams), and in an app with teams off they refuse to run before reading their flags: nothing is written, the exit code is 3, and the message names how to turn teams on (`features.teams: true` in `config/auth.ts` and `enabled: true` in `config/tenancy.ts`, then `node strut migrate`). Teams count as on by the engine's own rule: tenancy on in `config/tenancy.ts`, or `features.teams: true`. They are hidden rather than left out because the CLI loads a package's commands once, before any app config is read. `tenancySettings` moved to its own module without a framework import, so the commands can read it without loading the framework runtime; `app-config.ts` re-exports it.

## 0.5.1

### Patch Changes

- Sign-in works on every database the installer offers, and never silently keeps accounts in memory (acceptance 2026-12-13, N-02 and N-03).
  
  - **MySQL and MariaDB (N-03).** The native engine now keeps accounts, sessions, tokens, passkeys, teams and rate-limit counters in MySQL and MariaDB, on the same tables `node strut auth:migration` copies, through the framework's own ORM connection (the app's `DatabaseConnectionToken` when it is bound, so there is one pool). Before, a MySQL app (the installer's default) kept accounts in memory with only a warning, so nobody could sign in, even in production. Text compares byte for byte whatever the column collation, and the single-use, last-owner and counter operations are atomic under parallel connections.
  - **Never in memory by accident.** Once a database is configured, auth runs on it or stops the boot with the fix: an engine it has no store for, a session driver that isn't built, missing tables or an unreachable server. In production nothing is kept in memory, not even with `session: { driver: 'memory' }`, and an app with no database at all is refused. In-memory identity remains for tests that ask for it.
  - **A password kept only in `.env` (N-02).** Auth read `DB_PASSWORD` (and every other `DB_*` key) from `process.env`, which the framework's `Application` does not fill from `.env`, so PostgreSQL apps with a password failed to boot (`doctor`, `dev`, `build`, `start`). The provider now passes the environment the app booted with (`app.env()`: the process environment over `.env`) to the framework's own database reader.
  - **Filtering resources that have no auth policy.** With the role map alone (`admin: ['*']`), `filterableFields(admin, 'projects')` was empty although `can(admin, 'projects.viewAny')` was allowed, so admins saw no chart metrics and could not filter or sort. The provider now reads the readable fields of the app's generated `.strutvane/resources.json`: a role that may view the resource gets every non-hidden field, anyone else none. New `createPermissionProvider` option `resourceFields`.
  - The deprecated Better Auth adapter's warning no longer says it is removed "no earlier than 0.3".

## 0.5.0

### Minor Changes

- 2531d8c: Works with `@strutvane/framework` 0.5 (the 0.5 core train).
  
  - The peer dependency and `strutvane.compat` are now `^0.5.0`. The framework CLI refuses an add-on whose compat range doesn't accept its 0.x line (exit 7, `incompatible_package`), so auth 0.4 can't be used with framework 0.5, and auth 0.5 can't be used with framework 0.4.
  - No API changes in auth.
  - **A front end on another origin now needs both lists.** Framework 0.5 also checks the `Origin` header of every write that carries the session cookie, before auth sees the request. `auth.trustedOrigins` still decides sign-in and the other calls made before a session exists, but a signed-in write (sign-out, team members, your API) from an origin the framework doesn't trust now gets 419 `csrf_token_mismatch`. List that origin in `bootstrap/app.ts` too: `.withMiddleware((m) => m.validateCsrfTokens({ origins: ['https://spa.example.com'] }))`. Apps whose UI is served from `APP_URL` (the default) need no change.
  
  **Upgrading:** move `@strutvane/framework`, `@strutvane/auth` and `@strutvane/ui` (and your design) to `^0.5.0` together, run `npm install`, then `node strut migrate`.

## 0.4.1

### Patch Changes

- 7fda367: Faster commands and server start: `@simplewebauthn/server` (passkeys) is now loaded on the first passkey request instead of when the app boots. It cost 0.2–0.5 s (measured on Windows) on every `node strut` command, also in apps that don't use passkeys (strutvane-framework#35). Passkeys work the same.

## 0.4.0

### Minor Changes

- 31d752e: For `@strutvane/framework` 0.4 (the 0.4 core train).
  
  - The peer dependency and `strutvane.compat` are now `^0.4.0`. The 0.4 CLI refuses an add-on whose compat range doesn't accept 0.4 (exit 7, `incompatible_package`), so auth 0.3 can't be used with framework 0.4, and auth 0.4 can't be used with framework 0.3.
  - No API changes in auth. Its tables (team members included) are `internal`, so framework 0.4's new rules for pivot tables and includes don't touch them.
  
  **Upgrading:** move `@strutvane/framework`, `@strutvane/auth` and `@strutvane/ui` (and your design) to `^0.4.0` together, run `npm install`, then `node strut migrate` (framework 0.4 needs it to write the relation allow-list into `.strutvane/resources.json`).

## 0.3.1

### Patch Changes

- bd39611: `node strut auth:user:create` makes an account that can sign in (0.3 acceptance G-12, F-26): `--role <role>` (repeatable, from `config/auth.ts`, an unknown role is refused before anything is written), `--verified` (the email counts as confirmed), `--name` now optional (defaults to the part before the @), the password asked twice in a terminal when `--password-env` is not given, and every usage line says `node strut` (never `sv`). The admin API gains `IdentityAdmin.createUser()` for the same.
  
  Common passwords are refused by default (decision #142): `passwords.rejectCommon` in `config/auth.ts` (default `true`; `false` turns the check off) runs the built-in `commonPasswordCheck` wherever a password is set, unless the app passes its own `passwordCheck`. `install:auth` writes the switch into a new `config/auth.ts`. `TEST_PASSWORD` in `@strutvane/auth/testing` is no longer a common passphrase.
  
  Patch, not minor, although `passwords.rejectCommon` and `IdentityAdmin.createUser()` are additions: both are optional and additive, and every generated app depends on `^0.3.0`, which does not accept 0.4.0, so a minor would never reach the apps this fixes.

## 0.3.0

### Minor Changes

- Works with `@strutvane/framework` 0.3 (peer and `strutvane.compat` `^0.3.0`). Versions are plain 0.x from now on (0.3.0, 0.3.1, …), no more `-next.N` pre-releases. Upgrading from 0.2: register `config/auth.ts` in `config/index.ts` (`auth: defineConfig(() => authSettings)`), or the boot stops with `auth_config_not_loaded` and that fix.

### Patch Changes

- 8e2f3b5: Auth follows the app's API prefix and no longer adds `/v1` on its own: with no `version` in `config/api.ts` the endpoints are under `/api/auth/*`, like Laravel and the framework's routing default (`withRouting` `apiPrefix ?? '/api'`). An app that versions its API keeps `/api/v1/auth/*` by saying so (`prefix: '/api/v1'` or `version: 'v1'`). Before, `config/api.ts` `{ prefix: '/api' }` (or no file at all) put auth at `/api/v1/auth` while the app's API was at `/api`, so the UI's sign-in got 404s.
- App wiring and API tokens:
  
  - The provider stops the boot with `auth_config_not_loaded` (and the fix) when the app has a `config/auth.ts` that `config/index.ts` never registered, instead of running with the package defaults. Teams are read like the framework's ORM reads them (the config tree's `tenancy`, else `config/tenancy.ts`), so the two always agree.
  - Personal access tokens (`Authorization: Bearer svp_…`) now authenticate every route, not only `{api}/auth/api/me`. A bearer request never falls back to the session cookie. The token's abilities ride on the actor (`attrs.tokenAbilities`) as a ceiling that `PermissionProviderToken` applies on top of policies and roles. A token limited to some abilities is refused on app routes with 403 `insufficient_token_ability` until the framework's policy gate can apply abilities; tokens with every ability (`*`, the default) act as their user.
  - Rate limits count their keys in order and stop at the first refusal: an attempt the per-IP limit already refused no longer counts against the per-account limit.
- ee11a67: The email-verification confirm page (`GET {api}/auth/email/verify/:id/:hash`) now posts back under the auth API prefix. The app provider serves the engine with its base stripped, so the page's form action was `/email/verify/...`, outside the auth API, and verification failed (found on a fresh app, 2026-12-02). `createAuthHandler` takes a new `mountPath` option (default `''`), which the provider sets to `{api}/auth`.

## 0.2.0-next.5

### Patch Changes

- New command `node strut auth:user:password <email>` (or `--email`): set the password of an existing account, for example the first admin whose one-time password was never shown (found in the 2026-12-01 demo, where the app pointed at a command that did not exist and nobody could sign in).
  
  - The password comes from `--password-env <VAR>` when given; otherwise, in a terminal, from a hidden prompt asked twice (both must match); otherwise the command stops and says to use `--password-env`. It is never a flag and never printed or returned.
  - The same password rules as sign-up and `auth:user:create`; a refused password changes nothing and the message says why.
  - Every session of the account (remembered sign-ins too), personal access token, outstanding reset and email link and remembered device is revoked, and a password lockout lifted. Passkeys and TOTP stay. `password.changed` (domain event `auth.password.changed`) and the `password-changed` mail carry the new `via: 'system'`.
  - Exit codes: 2 usage, 3 refused (unknown email, refused password, the two entries differ, accounts kept in memory), 5 database unreachable, 130 cancelled.
  - API: `auth.system.setPassword({ userId, password })` (new `SetPasswordOutcome` type), `IdentityAdmin.setPassword({ email, password })` from `@strutvane/auth/admin`, `IdentityAdminError.issues`, and `createUserPasswordCommand()` from `@strutvane/auth/commands`.

## 0.2.0-next.4

### Patch Changes

- Find the app's database in a new Strutvane app. The skeleton's `config/app.ts` and `config/database.ts` default-export the framework's `defineConfig((env) => …)`, and the database password is read from `.env` only. Auth read those files as plain objects, so on a new SQLite or PostgreSQL app `node strut auth:user:create` (and every `auth:*` / `tenant:*` command and seeder) saw no database and refused with "This app keeps accounts in memory", and sign-in then answered 401.
  
  Auth now builds such files with the framework's own `Env` reader and resolves the database through the framework's `databaseSettings`, exactly like the app and `node strut migrate`: the SQLite file, or the PostgreSQL server, database, role, `DB_PASSWORD` / `DB_URL` and TLS mode (`DB_TEST_DATABASE` under `APP_ENV=testing`; plaintext to another machine refused in production). The booted provider uses the same rules, so a PostgreSQL app no longer opens auth's pool with default connection settings. A wrong `DB_*` value now stops the command with the key named (exit 3). The older `config/database.ts` shape with a `connection` object works as before.

## 0.2.0-next.3

### Minor Changes

- 8c64802: Account recovery, step-up and boot checks.
  
  - **Adding a tenant member** sends an invitation (202, the same answer for every address); the invitee joins by accepting it.
  - **Password reset** and the first mailbox proof of a never-verified account now remove every other way into the account: sessions, personal access tokens, passkeys, the authenticator app (TOTP) and its recovery codes. The owner is mailed the list of what was removed (`password-changed` gains `via` and `removed`; new mail kind `credentials-removed`). Audit events `passkey.removed`, `two-factor.disabled` and `token.revoked` are emitted for each.
  - **Changing the password in settings** also revokes personal access tokens. Passkeys and TOTP are kept by default; the new option `passwords.keepSecondFactorsOnChange: false` removes them too. An account setting its first password always keeps its passkeys.
  - **Leaving an impersonation** (`DELETE /impersonate`) signs out (204) instead of starting a new admin session.
  - **Creating a personal access token** and **finishing a passkey registration** need a recent password confirmation, like the other sensitive settings.
  - **Email verification links:** opening the link (GET) shows a page with a confirm button; the POST verifies.
  - **Boot check:** a plain-http `appUrl` outside local development hosts is refused whenever a feature that sets cookies is on (not only email links).
  - **First admin on MySQL/MariaDB:** concurrent runs queue on a guard row in the new `auth_locks` table. Run `node strut auth:migration` then `node strut migrate` to add the new migration.
  - **Deleting a user** removes their sessions, tokens, passkeys, recovery codes, links, memberships and roles in the same transaction (framework delete hook). `deleteUserAuthRows(db, id)` is exported for code that deletes users directly; `auth.system.forgetUser(id)` does the same on the engine's store.
  - **Reset, email-link and sign-up requests** do the same work for every address before answering; the lookup, writes and mail run after the response.
- 7b6a4b2: Apps rendered from the skeleton boot with sign-in on (issue #5), and auth installs itself.
  
  - **Both policy styles in `app/policies`.** A framework policy (a class or object with `viewAny`, `view`, `create`, `update`, `delete`, `before`: what the skeleton's `user.policy.ts` and `make:migration` write) is left to the framework's gate; `definePolicy(...)` files are still compiled by auth. The boot no longer fails with "must default-export definePolicy(...)". A file that exports neither fails the boot with `invalid_policy_file` (a `BootError` that names the fix). `loadPolicies(root, { onFrameworkPolicy })` (still exported from `@strutvane/auth/provider`) returns only the `definePolicy` ones.
  - **`node strut install:auth`:** registers `@strutvane/auth/provider` in `bootstrap/providers.ts` (through the framework's app patcher, 0.2.0-next.2+; with an older framework it prints the two lines to add), copies the migrations and writes `config/auth.ts` when the app has none. Every step is idempotent; a provider that must be added by hand exits 3.
  - **Integer keys.** `actor.id` compares with `int4` columns (the integer primary keys every generated table has): it binds as the integer it spells, and an id that is not a canonical in-range integer (`'042'`, `'4.2'`, a uuid) never matches, in memory and in SQL. New exports `ACTOR_ID_TYPES` and `actorIdFor`. `{ action, own: true }` role grants work on an `int4` `ownerId`. `actor.tenantId` and `actor.attrs.*` keep their exact types.
  - **API base:** a `config/api.ts` prefix that already ends in a version (`/api/v1`) is used as it is (never `/api/v1/v1`); `version: ''` means none.
  - **In-process test requests** (`APP_ENV=testing`, no socket) count as loopback for the per-IP limits, without the missing-client-address warning. Every other environment still warns.

## 0.2.0-next.2

### Minor Changes

- 7830479: Features default to off unless set, and tenant roles are separate from platform roles.
  
  - **Every feature switch is explicit.** The engine no longer turns anything on by itself: `registration` is on only with `registration: true`, `teams` only with tenancy on (`config/tenancy.ts` `enabled`) or `features.teams: true`; every other optional feature stays off unless `config/auth.ts` sets it. Without tenancy the engine's `/teams…` routes do not exist (the same 404 as an unknown path). `createNativeEngine` no longer defaults `registration` and `teams` to on: pass them in `config.features` when you build the engine yourself.
  - **A team's creator is its `owner`.** `owner` is the reserved tenant role (it manages members and invitations); `admin` is the platform role only. Role map entries without a `scope` are platform roles (`'global'`); give tenant roles `scope: 'tenant'` (or `'any'` for both places, where inside a tenant the grants reach only resources with a `tenantId` column). Actors inside a tenant match only tenant grants. Invitations, `POST /tenants/:id/members` and the admin API accept only tenant roles. The boot refuses `owner` as a platform role, `admin` as a tenant role, and a platform role with a tenant permission (set the role's scope instead). Grant names (`Decision.reason`) drop the `@global` suffix and spell out `@tenant` and `@any`.
  - **Existing data moves on boot.** On SQLite and PostgreSQL, team memberships and pending invitations that still say `admin` become `owner` (idempotent; a warning says how many rows moved). `createFirstAdmin` refuses `owner`.

## 0.2.0-next.1

### Minor Changes

- **The app owns its `users` table; auth ships ordinary migrations and never creates or alters a table at runtime (decision #2).** Breaking, pre-1.0 (a minor bump).
  
  - New: `migrations/2026_11_18_000001_add_auth_columns_to_users_table.ts` (adds `two_factor_secret`, `two_factor_confirmed_at`, `two_factor_last_step`, `current_team_id` to the skeleton's `users`) and `migrations/2026_11_18_000002_create_auth_tables.ts` (auth's own tables, all `internal`). Both are Schema-builder migrations, so they run on MySQL, MariaDB, PostgreSQL and SQLite and roll back cleanly.
  - `node strut auth:migration` now copies these files into `database/migrations` (never overwriting a file the app already has) instead of writing SQL; it no longer needs a database. New exports `copyAuthMigrations`, `AUTH_MIGRATIONS`, `authMigrationsDirectory`.
  - The SQLite and PostgreSQL stores no longer run DDL: `sqliteAuthStore` / `sqliteCounterStore` stop creating tables, and `SQLITE_SCHEMA`, `POSTGRES_AUTH_STATEMENTS` and `ensurePostgresAuthSchema` are removed, as are the v1 SQL files in `migrations/{postgres,sqlite}/`.
  - The stores read and write the skeleton's columns: user ids are the table's integer key (decimal strings such as `'42'`), and `email_verified_at`, `two_factor_confirmed_at`, `created_at` and `updated_at` are timestamps written like the ORM writes them. A malformed user id is "not found" before it reaches SQL. Email-verification links and system operations accept integer user ids.
  - The sessions table is now `auth_sessions` (the framework reserves `sessions`). Passkey uniqueness moves to `credential_key` (the credential id's SHA-256), so a 1024-character WebAuthn credential id fits every engine's index limit.
  - Boot checks the auth columns of `users` too, and `config/database.ts` may use the skeleton's flat shape (`pgsql`, `database` as the SQLite file; the default SQLite file is now `database/database.sqlite`).
- **`createFirstAdmin()`: the app's first administrator from a seeder, on every engine (decision #13).**
  
  `createFirstAdmin(db, { email, name?, password?, role? })` (from `@strutvane/auth`) runs on the seeder's framework connection (`SeedContext.db`), so it works on MySQL, MariaDB, PostgreSQL and SQLite without a running app. It creates the account once (email verified, scrypt hash, role `admin` by default) in one locked transaction. Without `password` it returns a generated 24-character `oneTimePassword` to show once; the password is never logged. It refuses, changing nothing, with `FirstAdminError` and a stable code: `first_admin_exists` (re-seeding is safe), `email_taken` (an existing account is never promoted), `validation_failed`, `auth_tables_missing`.
- 2d3a47a: **Joins the 0.2 core train on `@strutvane/framework` 0.2 (CONSISTENCY #123, #69, #128).** Breaking, pre-1.0 (a minor bump).
  
  - The framework peer is now `^0.2.0-next.0` (was `^0.1.0-next.1 || ^0.2.0-next.0`), and `strutvane.compat` matches it.
  - Every code is lowercase `snake_case`, like the framework's. Problems from the provider and middleware are `forbidden`, `not_found`, `validation_failed`, `tenant_required`, `malformed_request`, `unsupported_media_type` and `payload_too_large`. `InvalidFilterError` is `invalid_filter`. `AUTH_ERRORS` registers `invalid_filter`, `invalid_credentials`, `email_unavailable`, `invalid_token`, `two_factor_required`, `email_not_verified`, `tenant_required`, `malformed_request` and `unsupported_media_type`, so every problem auth returns renders with a proper title (`two_factor_required`, `email_not_verified` and `malformed_request` used to fall back to a humanized code).
  - Finding codes are lowercase too: `tenancyAudit` (`rls_disabled`, `rls_not_forced`, `no_restrictive_policy`, `runtime_role_bypasses_rls`, `runtime_role_owns_table`, `definer_view`, `security_definer_function`, `tenant_setting_default`), `findSessionSet` (`session_set`, `session_set_config`, `set_local`, `persistent_set`, `session_reset`) and `relationKeyAudit` (`relation_table_missing`, `relation_key_not_unique`). Update CI scripts that compare the old names.
  - Field issues keep `{ path, field, code, message }`, and are now checked against the framework's `ValidationIssue` type.
  - A new source-scan test fails on any uppercase code in `src`.

## 0.2.0-next.0

### Minor Changes

- 11fa5e0: Harden tenant resolution for anonymous requests, rate limiting and policy evaluation defaults.
  
  - Anonymous requests are no longer scoped to a tenant unless `tenancy.allowAnonymousTenant` allows it; the app provider honours `X-Tenant-Id` only for tenant-less service actors. `requireAuth` is now checked before tenant resolution.
  - Identity engines count requests without a peer address against a shared fallback bucket (new `allowMissingPeer` and `logger` options); IPv6 clients are limited per `/64`; the memory store evicts expired and per-IP keys before per-account keys. The app provider reads the `clientAddress` of the `http.onRequest` payload and accepts `auth.trustedProxies`.
  - The app provider binds the seed admin role to the seeded account and fails boot if it cannot be created; its `POST` endpoints require `application/json`, refuse cross-site requests (new `auth.trustedOrigins`) and stream-limit bodies to 16 KiB.
  - Policies: mistyped record values make checks throw; `role: []` is a definition error; null actor values never widen allow rules under negation; new rule/field option `scope` (`'any' | 'global' | 'tenant'`); combined rule limits are checked at definition time; new `filterableFields()` and `restrictedFields`; `maskRecord` keeps only readable schema fields and `unwritableFields` reports non-schema keys.
  - `validateFilter` accepts `allowedFields`; error reasons are escaped and truncated and no longer name tables; new `safeLabel`.
  - `diffChanges` / `recordAudit` accept `maskFor` to redact fields with read rules.
  - SQL: text comparisons use `COLLATE "C"` by default (`textCollation: 'database'` to opt out).
  - Postgres: `tenancyAudit` follows role membership, requires tenant policies to apply to every role and read the tenant setting, and flags role/database defaults for it (new `setting` option, code `TENANT_SETTING_DEFAULT`); `findSessionSet` recognises `ALTER ROLE/DATABASE … SET`, `RESET` and quoted names; `withTenant` rejects with `TransactionAbortedError` when Postgres rolled the transaction back; new `relationKeyAudit`.
  - Native engine: tenant creation rotates the session token; a completed password reset invalidates the user's other reset tokens. Better Auth adapter: error-code mapping only reads own keys.
- **Strutvane's own identity engine is now the default (ADR-0023).** This is a breaking release: pre-1.0, breaking changes ride a minor bump (blueprint §8, CONSISTENCY #128). Read "Migrating from v1" in the README.
  
  - **New engine** (from spike 20, with all its tests and both audit rounds): email + password, email verification, password reset, passwordless email links, TOTP two-factor with recovery codes, passkeys (`@simplewebauthn/server`), sessions, personal access tokens, teams and impersonation. Each sign-in option is a feature switch in `config/auth.ts` `features`, using CONSISTENCY #25/#107's names: `password`, `registration`, `emailVerification`, `passwordReset`, `passwordConfirmation`, `twoFactor`, `passkeys`, `emailLink`, `apiTokens`, `teams`, `impersonation`. Every secret is stored as a keyed digest, cookies are `__Host-` on https, and account pre-hijacking is closed (#114, #122). The last-admin guard and the passkey counter are atomic (#117).
  - **Storage** goes through a store port: PostgreSQL (`@strutvane/auth/postgres`, on the framework's `Database` in an app), SQLite (`@strutvane/auth/sqlite`) and memory. The identity tables ship as ordinary migrations (`migrations/{postgres,sqlite}`), applied by `migrate`.
  - **Provider:** it binds `SessionCookieToken`, so the session layer and the framework's CSRF check use one cookie name (#105). The engine's routes are served under `{api}/auth` (Laravel Fortify's names), alongside the v1 endpoints. Mail goes through `AuthMailerToken`. Auth domain events go to the framework event bus: `auth.user.registered`, `auth.login.failed`, `auth.role.assigned`, `tenant.created` and more.
  - **Contract:** `IdentityEngine` error codes are lowercase `snake_case` (#68), plus the new codes `two_factor_required` and `email_not_verified`. Field issues are `{ path, field, code, message }` (#69). Signed links answer 403 `invalid_signature` / `signature_expired` (#67). The contract kit takes each engine's tenant-owner role, which is `admin` for the native engine.
  - **Better Auth is deprecated:** `@strutvane/auth/better-auth` stays, logs one `DeprecationWarning` and is removed no earlier than 0.3. Apps reach it only with `identity: 'better-auth'`. Its v1 package migration moved to `migrations-better-auth/`.
  - **One kernel:** `@strutvane/framework` is a peer (`^0.1.0-next.1 || ^0.2.0-next.0`). Requires Node.js 24.3 or newer.
- 81dcbb0: Depend on the merged `@strutvane/framework` as a **peer** (`^0.1.0-next.1`) instead of `@strutvane/core` and `@strutvane/contracts`. Imports now use `@strutvane/framework/core` and `@strutvane/framework/contracts`, so an app has exactly one kernel: before, installing this package next to the framework added a second copy of core, and its container tokens and error classes did not match the framework's (the logger binding was not found and errors rendered as 500). Requires Node.js 24.3 or newer.
- 6b19ec8: The identity tables ship as a package migration (`migrations/postgres/`, declared through `strutvane.migrations`), so `sv migrate` creates them; `sv auth:migration` is no longer a required step.
- 188fa73: Persistent identity for apps: with `session.driver: 'database'` on PostgreSQL the provider runs the Better Auth engine on the app's database (accounts, sessions, tenants and memberships survive restarts), with the tables written by the new `sv auth:migration` command. The seed admin is created once and never overwritten. Tenant owners manage members over `/auth/tenants/:id/members`. New `@strutvane/auth/admin` (`openIdentityAdmin`: idempotent `ensureUser`, `ensureTenant`, `setMember` for seeders) and commands `auth:user:create`, `tenant:create`, `tenant:member:add`. `IdentityEngine` gains system operations (`findUserAsSystem`, `createUserAsSystem`, `createTenantAsSystem`, `findTenantAsSystem`, `listMembersAsSystem`), `addMemberAsSystem` accepts any configured role and replaces an existing one, and `createBetterAuthEngine` takes `globalRoles`.
- f8364bc: Public sign-up is now off by default. The app provider accepts `POST /auth/sign-up` only when `config/auth.ts` sets `registration: true`; a config that omits the key (or sets any other value) gets the existing `403 FORBIDDEN` problem. Apps that rely on open registration must set `registration: true` explicitly.
- 678a856: Enforce the role map of `config/auth.ts` and add `defineAuthConfig`.
  
  - New `compileRoleMap({ roles, wildcardExclude, newModelDefaults })`. Role permissions (`'<resource>.<action>'` with `*` wildcards, and `{ action, own: true }` for records whose `ownerId` is the actor) become allow grants combined with the policies: `(policy allows OR role grants) AND NOT policy denies`. `own` grants compile to SQL and never match on a model without a text/uuid `ownerId`. Resource wildcards skip `wildcardExclude` resources and, inside a tenant, reach only models with a `tenantId` column. `scope` (`'any' | 'global' | 'tenant'`) works per role or per permission. `newModelDefaults: 'admin-only'` limits unnamed models to the full `'*'` grant. Malformed role maps throw `PolicyDefinitionError` at boot. Without roles, behaviour is unchanged.
  - `createPermissionProvider(policies, { roles, schemas })`: resources without a policy are decided by the role map alone; the provider exposes `roles` and implements `filterableFields(actor, resourceType)` (the readable fields; an unknown resource gets an empty set).
  - Policies accept extra grants: `decide`/`can`/`explain(actor, action, record?, grants?)` and `filterFor(actor, action, grants?)` (new `ExtraGrant` type).
  - The app provider compiles `roles`, `wildcardExclude` and `newModelDefaults` from `config/auth.ts`; a malformed role map fails the boot.
  - New `defineAuthConfig` and `AuthConfig`: a typed `config/auth.ts` (unknown keys are compile errors), deep-frozen like core's `defineConfig`. `AppAuthConfig` is now an alias of `AuthConfig`.

### Patch Changes

- 8614341: The persistent identity (`session.driver: 'database'`) now gives up on a database connection after 10 seconds. Before, a database that accepted TCP connections but never answered (black-holed or wedged) hung the app's boot and every authenticated request indefinitely; now the boot fails and requests fail closed.
- d5ce543: The app provider now enforces policy field rules on the resource API: fields an actor may not read are removed from every record (`resource.serialize`), and creates or updates that send a field the actor may not write are refused with 403 (`resource.beforeWrite`). Previously only filters and sorts honoured read rules.
- 0a17436: Client IP resolution behind a trusted proxy now accepts `X-Forwarded-For` hops that carry a source port (`203.0.113.7:51234`, `[2001:db8::7]:443`), as some proxies send them. Such hops used to be treated as malformed, so every client behind the proxy counted against the proxy's single per-IP rate-limit bucket and one client could block sign-in for everyone.
- 2eaf8eb: The Better Auth adapter now pins Better Auth's origin check for cookie-authenticated writes on. Better Auth switches that check off by itself when it detects a test environment (`NODE_ENV=test`), so a deployment running with that value lost it silently.
- 08fc646: The Better Auth adapter now invalidates every other outstanding password-reset token of a user when a reset completes, matching the native engine. Previously an older reset link stayed usable after the password had been reset. The identity contract suite (`@strutvane/auth/testing`) checks this for every engine.
- 882c509: The Better Auth engine revokes the session the browser presented when a sign-in issues a new one (defence in depth against session fixation), as the native engine already did; the identity contract now checks it for every engine.
- fecc148: The Better Auth adapter now rejects sign-ups with an empty name or a name longer than 200 characters (`VALIDATION_FAILED`), like the native engine and `createUserAsSystem`. Better Auth itself accepted any name.
- 113acb4: A refused tenant switch on the Better Auth engine no longer drops the caller's current tenant (membership is checked before Better Auth is asked). The manifest no longer offers fields an actor may not read and marks fields they may not write as read-only (`manifest.build`).
- ff10dfe: The app provider now answers `POST|GET /auth/tenants` and `POST /auth/switch-tenant` only when tenancy is on (`config/tenancy.ts` `enabled: true`), as documented; otherwise they are 404. Before, any signed-in user of an app without tenancy could create a tenant and act as its `owner`.

## 0.1.0-next.0

### Minor Changes

- First implementation of `@strutvane/auth` (Phase 1/2 core):
  
  - Policy engine: `definePolicy` with a typed predicate builder, allow/deny with deny-wins and deny-by-default, field rules (`readableFields`, `maskRecord`, `unwritableFields`), `explain()` and `Decision.reason` strings; actor binding with the null-never-matches rule; one shared validation gate; in-memory evaluation (`can`) and bound contracts `QueryFilter`s for lists (`filterFor`), proven equivalent on Postgres with property-based tests.
  - `createPermissionProvider(policies)`: the contracts `PermissionProvider`, deny by default.
  - `@strutvane/auth/provider` for Strutvane apps: policies from `app/policies` bound as `PermissionProviderToken`, actor/tenant resolution on `http.onRequest`, sign-up/sign-in/sign-out/me and tenant (create/list/switch) endpoints on the native engine, the `seedAdmin` account, and `defaultRoles`; `createNativeEngine({ globalRoles })` for roles outside tenants.
  - `@strutvane/auth/sql`: parameterised, two-valued, NULL-safe Postgres compiler (strpos/starts_with/right, ASCII-only case folding, correlated scalar subqueries for to-one relations).
  - Tenancy: resolver chain (subdomain, path, trusted-only header, session); `@strutvane/auth/postgres` with `withTenant`, RESTRICTIVE RLS and role migration SQL (ADR-0007), `tenancyAudit`, the `findSessionSet` lint and a shared Postgres rate-limit store.
  - Identity: the `IdentityEngine` interface with `authenticate(request) → { actor, headers }`; a native in-memory engine; the hardened Better Auth adapter (`@strutvane/auth/better-auth`, ADR-0013) with per-IP and per-account limits, trusted proxies only and per-request membership resolution; the contract suite as `@strutvane/auth/testing`.
  - Audit: `recordAudit` with field-level diffs and redaction, the `AuditSink` interface and an in-memory sink.
  - Middleware: framework-agnostic core with Hono (`@strutvane/auth/hono`) and node:http/connect (`@strutvane/auth/node`) adapters.
