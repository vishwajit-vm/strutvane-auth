# CLAUDE.md: Strutvane Auth (`@strutvane/auth`)

Project memory for Claude Code in this repository. Keep this file short, accurate and current.

## Ecosystem memory (shared by every Strutvane repo)

The file below is synced from strutvane-tooling and is identical in every repo. It covers how the whole ecosystem fits together: repo map, decisions, connection rules, standards, workflow and current status. Read it before changing anything.

@.claude/ECOSYSTEM.md

## What this repo is

Enterprise authentication and authorization for TypeScript apps: Strutvane's own identity engine (ADR-0023), RBAC/ABAC compiled to SQL, multi-tenancy with row-level security and audit.

It is one repo of the **Strutvane** polyrepo ecosystem (one GitHub repo per package; see ADR-0002). The hub with the full blueprint is https://github.com/vishwajit-vm/strutvane. Locally it is the umbrella folder two levels up: `../../docs/`.

## Status

- **v2 (released as plain 0.x since 0.3.0, decision #137; see NEXT.md for the branch in progress): the native identity engine is the default (ADR-0023).** One concept per file in `src/`:
  - `engine/`: the identity core ported from spike 20 (`auth.ts` createAuth, `config.ts` features/limits, `core/`, `crypto/`, `password/`, `totp/`, `tokens/`, `limits/`, `services/` incl. `system.ts`, `ports/` = the store/counter/mailer/events/cookies ports, `http/routes.ts` Fortify-style handler, `store/` memory, SQLite (`/sqlite`), PostgreSQL (`/postgres`), MySQL/MariaDB (`mysql.ts`, internal: on the framework ORM `Connection`, byte-exact text compares, counter keys hashed; contract in `test/support/store-contract.ts`, real servers in `test/integration/mysql-identity.test.ts`)). Tests: `test/engine/` (every behaviour suite runs on memory, SQLite and PGlite).
  - **Schema (decision #2):** the app owns `users` (the skeleton's migration); auth ships `migrations/*.ts` (Schema builder: `add_auth_columns_to_users_table`, `create_auth_tables`, all `internal`), copied by `auth:migration` / `copyAuthMigrations` (`src/migrations.ts`). No runtime DDL anywhere in `src` (`test/engine/migrations.test.ts`). `engine/store/users-table.ts` maps the skeleton's integer ids and timestamps; sessions live in `auth_sessions`. Store tests run on the DDL the framework compiles from the real migrations (`test/global-setup.ts`, `test/support/`).
  - `first-admin.ts`: `createFirstAdmin(db, …)` on the seeder's framework `Connection`, every engine (decision #13). Tests: `test/first-admin.test.ts`, plus a real-Postgres race in `test/integration/app-identity.test.ts`.
  - `policy/`: `schema.ts` (model metadata, identifier safety), `filter.ts` (contracts `QueryFilter` constructors + folding), `bind.ts` (actor refs, null-never-matches), `validate.ts` (the shared gate + limits), `evaluate.ts` (in-memory), `builder.ts` (typed `row`/`actor` proxies), `policy.ts` (`definePolicy`, field rules, explain, extra grants), `roles.ts` (`compileRoleMap`: the `config/auth.ts` role map → grants), `provider.ts` (`createPermissionProvider`, role-only resources, `filterableFields`), `catalog.ts` (the framework's `ResourceCatalog` → role-only schemas: tenant/owner columns, checked, fail closed; RFC-0027, B-02; tests `test/resource-catalog.test.ts`)
  - `sql/`: the Postgres compiler (subpath `@strutvane/auth/sql`)
  - `tenancy/resolver.ts`; `postgres/`: `withTenant`, RLS/role SQL, `tenancyAudit`, `findSessionSet`, Postgres rate-limit store (subpath `/postgres`)
  - `identity/`: `engine.ts` (the `IdentityEngine` contract, lowercase codes), `native.ts` (the native engine as an `IdentityEngine`), `engine-config.ts` (`config/auth.ts` → engine settings), `app-identity.ts` (engine + store selection), `app-database.ts` (the app's database from the skeleton's flat `config/database.ts` through the framework's own `databaseSettings`: engine, SQLite file, PostgreSQL pool, DB_PASSWORD/DB_URL from the environment, test database, TLS rules), `identity-setup-error.ts`, `better-auth.ts` (**deprecated** adapter, subpath `/better-auth`, one DeprecationWarning), `rate-limit.ts`, `limiter.ts` (used by the deprecated adapter)
  - `events.ts` (engine events → framework event bus, `auth.*` / `tenant.*`), `tokens.ts` (`AuthMailerToken`)
  - `http/`: request meta (socket peer, unforgeable) and trusted-proxy client IP
  - `audit/audit.ts`; `middleware/`: `core.ts`, `hono.ts`, `node.ts`; `testing/`: contract suite + helpers (subpath `/testing`)
- App wiring (2026-12-02): `app-config.ts` (`assertAuthConfigLoaded`: boot error `auth_config_not_loaded` when `config/auth.ts` exists but `app.settings.auth` is undefined; `tenancySettings`: config tree, else `config/tenancy.ts`, the framework's rule). Personal access tokens: `native.ts` `authenticate` takes `Authorization: Bearer` first (never falls back to the cookie); abilities ride in `attrs.tokenAbilities` (`token-abilities.ts`; NOT `Actor.permissions`, which auth's policies treat as grants) as a ceiling in `policy/provider.ts`; the provider hook refuses narrowed tokens on app routes (403 `insufficient_token_ability`) because the framework gate does not read abilities yet. Limiters count keys in order and stop at the first refusal. Tests: `test/app-config.test.ts`, `test/token-actor.test.ts`, `test/engine/limit-order.test.ts`.
- **Keep a way to sign in (#35, 0.5.5):** `core/sign-in-methods.ts` decides which ways in count (password only with `features.password`; email links on → no guard); stores apply it atomically in `deletePasskeyKeepingSignIn` under a lock on the user's `users` row (SQLite: write lock). Any future operation that removes a way in (social unlink, RFC-0025) must take the same lock and add its kind to `SignInCredential`. `system.removePasskey` is guarded unless `allowLastSignInMethod: true`. **Guard retries (#38, 0.5.6):** both SQL guards retry the whole transaction on a conflict (`store/retry.ts`: PostgreSQL 40001/40P01, MySQL/MariaDB `ER_LOCK_DEADLOCK` 1213; never 1205 lock wait timeout; 4 attempts, then fail closed); MySQL via `transactionWithRetry`, which never retries inside an app transaction (`inTransaction()`). Forced-deadlock tests in `test/integration/mysql-identity.test.ts`. **Unknown session `method` (#36):** reads as `'unknown'` (`store/session-method.ts`, one warning per value via the store's `logger` option); unknown `state` still throws. Tests: `test/engine/sign-in-methods.test.ts`, the store contract, `test/integration/postgres-store.test.ts` / `mysql-identity.test.ts` races.
- **Auth kits (RFC-0030, branch feat/auth-kits):** `kits.ts` (subpath `/kits`: the kit → switch table as data), `kit-source.ts` (edits only the `features` literal of `config/auth.ts`), `kit-command.ts` (`auth:kit`: downgrades count via `store.credentialImpact`, refuse teams/stranded accounts, revoke tokens, keep 2FA/passkeys), `features-report.ts` (`GET {api}/auth/features` for ui). Switches `browserSessions` (default on) and `screens`. Tests: `test/kits.test.ts`, `kit-source.test.ts`, `kit-command.test.ts`, `features-endpoint.test.ts`, `engine/kit-switch.test.ts`, the store contract.
- Attack-class regression tests live in `test/security-regressions.test.ts` (plus provider-level ones in `test/app-provider.test.ts`).
- Tests are in `test/`: unit, fast-check property (SQL ≡ in-memory on PGlite, plus mutation checks), RLS on PGlite, the identity contract on the native engine, VAPT (`vapt.test.ts`), type-level (`*.test-d.ts`) and README examples (`readme.test.ts`: update both together). `test/integration/` needs Docker: real PostgreSQL 18 (the identity store's races, the provider with persistent identity, pooling, session leaks, bypasses, the deprecated Better Auth contract + TRIPWIRE tests).
- Gates: `npm run ci` (lint → typecheck → tests + coverage 90/90/85/90 → build) and `npm run test:integration`. `src/identity/better-auth.ts` is excluded from unit coverage; the integration suite covers it.
- `config.ts`: `defineAuthConfig` / `AuthConfig` (typed `config/auth.ts`). Role names: the role map's keys plus `admin` (the team-managing role; a tenant's creator), else `rolePreset`. The deprecated Better Auth adapter keeps v1's `owner`. Role-map tests: `test/roles.test.ts` (incl. PGlite SQL ≡ in-memory).
- `provider.ts`: the Strutvane app provider (`@strutvane/auth/provider`; policies + role map → `PermissionProviderToken`, `auth.identity` hook, auth + tenant member endpoints, field rules via `field-rules.ts`). Engine selection: `identity/app-identity.ts` (native on PostgreSQL via the framework `Database` or its own pool, SQLite, or MySQL/MariaDB on the app's `DatabaseConnectionToken`; never a silent in-memory fallback once a database is configured, and never memory in production (N-03); DB_* values come from the framework's `app.env()`, not `process.env` alone (N-02); Better Auth only with `identity: 'better-auth'`). Role-only resources: `resource-catalog.ts` reads `ResourceCatalogToken` (only with `generatedResources: 'role-map'`; unbound → unchanged behaviour); `resource-fields.ts` reads `.strutvane/resources.json` for `filterableFields` (charts N-08). The provider binds `SessionCookieToken` in `register()` (one cookie-name source, #105). `admin.ts` (`/admin`: seeders and scripts) and `commands.ts` (`install:auth` via `install.ts`, `auth:migration`, `auth:user:create` (built by `createUserCreateCommand`: `--role`, `--verified`, optional `--name`, hidden prompt; admin side `IdentityAdmin.createUser`; tests `test/user-create-command.test.ts`), `auth:user:password` (built by `createUserPasswordCommand`; hidden prompt in `hidden-prompt.ts`, messages in `command-messages.ts`, engine side `auth.system.setPassword`, admin side `IdentityAdmin.setPassword`), `tenant:create`, `tenant:member:add`). Policy files: `policy/discover.ts` (`loadPolicies`: framework class policies are left to the framework gate, `definePolicy` files are auth's, anything else fails the boot with `invalid_policy_file`). `loadAuthProject` (admin.ts) builds framework `defineConfig((env) => …)` config files with the framework's `Env`, as the app does. Tests: `test/app-provider.test.ts`, `test/app-identity.test.ts`, `test/app-database.test.ts` (the skeleton's config files, verbatim in `test/support/skeleton-config.ts`), `test/field-rules.test.ts`, `test/integration/app-identity.test.ts`, `test/integration/skeleton-config.test.ts`. `auth:user:password`: `test/user-password-command.test.ts` (CLI, fake TTY), `test/hidden-prompt.test.ts`, `test/engine/system-password.test.ts` (3 stores), a row in `test/engine/recovery-credentials.test.ts`, plus the skeleton-config tests (SQLite and PostgreSQL).
- **Deferred** (see README "Not built yet"): screens and installer; framework `Hash`/keyring and `APP_PREVIOUS_KEYS`; forced admin password change (#29); ability-based impersonation (#70); an ORM-model-backed store; SSO/SCIM; schema- and database-per-tenant.
- **`@strutvane/framework`:** peer and `strutvane.compat` `^0.5.6` (minimum since auth 0.5.4: the role map imports `ResourceCatalogToken`; core train, #128; lowercase codes #123, issue `field` #69; the CLI refuses add-ons whose compat doesn't accept its 0.x line), dev dependency `0.5.6` from npm (what new apps get, so tests see what apps run; `createAppPatcher` for `install:auth` needs 0.2.0-next.2+). Never commit a `file:` spec or a lockfile pointing at a tarball.
- **Common passwords (decision #142):** `passwords.rejectCommon` (default `true`) makes `createAuth()` use `commonPasswordCheck` unless a `passwordCheck` is passed; `test/engine/common-passwords.test.ts`. Test passwords must not be on that list (`TEST_PASSWORD` changed for this).
- Every code in `src` is lowercase `snake_case`; `test/error-codes-source.test.ts` fails on an uppercase one (allow-list: Node and SQLSTATE codes only).
- Changesets left pre mode at 0.3.0 (decision #137): plain 0.x versions, never `changeset pre enter` again.
- **Upgrading Better Auth:** the peer is pinned exactly, because the adapter uses the semi-internal `$context.adapter`. Re-run `test:integration`; a failing TRIPWIRE test means Better Auth changed behaviour the adapter relies on (ADR-0013).
- Design first: read this package's spec and the ADRs (0007, 0008, 0023), and write or extend an RFC before changing any public API.
- The source of truth for decisions is `../../docs/00-executive-summary.md`. If anything here conflicts with it, that file wins.
- The package spec is `../../docs/07-package-auth.md` (online: https://github.com/vishwajit-vm/strutvane/blob/main/docs/07-package-auth.md).

## Boundaries (non-negotiable)

- `@strutvane/framework` is a **peer** (one kernel): import it only through `@strutvane/framework/core`, `/contracts` and the root entry's tokens. Never import another product package (`@strutvane/ui`, `files`, `logs`). Optional engines (Better Auth, openid-client, SAML) are optional peers behind adapters.
- Cooperation with other Strutvane packages happens **only through the six connections** of hub docs/17 (contracts, container tokens, hooks, domain events, installer `enhances`, HTTP).
- Public API changes need a changeset, docs and tests. Contract changes need an RFC.

## Conventions

- TypeScript strict, ESM only, Node 24.3+ (Node 26 LTS is the target). No decorators or reflection.
- Validation uses Standard Schema with Zod 4 as the default. Errors are RFC 9457 problem+json.
- Tooling: npm, tsdown (build), Biome (lint/format), Vitest (tests), Playwright (UI e2e), Testcontainers (DB).
- Code generation and AST work pin the TypeScript 6 compiler API (`@typescript/typescript6`), because TypeScript 7 has no compiler API.
- Releases: Changesets, npm trusted publishing (OIDC) with provenance. Core packages share a major release train.
- **Docker is local-only and never committed** (ADR-0006). Never commit `.env`; keep `.env.example` complete and documented.
- Windows, macOS and Linux are all first-class. Use no bash-only scripts.

## Definition of done (for any change)

Code, tests, docs and a changeset ship together. Security implications are noted. The CLI help or reference is updated if commands changed.

## Where things are

- `.claude/skills/`: task playbooks for this package (invoke by name)
- `.claude/agents/`: specialised reviewer subagents
- `.claude/commands/`: slash commands (`/spec`, `/pre-pr`)
