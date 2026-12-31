<div align="center">

# Strutvane Auth

**Enterprise authentication and authorization for TypeScript apps: Strutvane's own identity engine (passwords, email links, 2FA, passkeys, API tokens, teams, impersonation), RBAC/ABAC compiled to SQL, multi-tenancy with row-level security and audit.**

[![npm](https://img.shields.io/npm/v/@strutvane/auth)](https://www.npmjs.com/package/@strutvane/auth)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Part of Strutvane](https://img.shields.io/badge/ecosystem-Strutvane-1f3a5f)](https://github.com/vishwajit-vm/strutvane)

</div>

> [!NOTE]
> **Status: released on npm in plain 0.x versions (0.5.0, 0.5.1, …), on the 0.5 core train with `@strutvane/framework` 0.5; the API can still change before 1.0. The native identity engine ([ADR-0023](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0023-native-identity-engine-default.md)), authorization, tenancy and audit are implemented, tested and on npm.** It follows [ADR-0007](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0007-tenancy-rls-enforcement-rules.md) (tenancy) and [ADR-0008](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0008-policy-predicates-two-valued-semantics.md) (policy semantics). Coming from v1? See [Migrating from v1](#migrating-from-v1-better-auth--native).

## What it is

Strutvane Auth is part of **[Strutvane](https://github.com/vishwajit-vm/strutvane)**, a TypeScript framework and package ecosystem for building enterprise B2B applications. It works **standalone** in any Node app, or **integrated** with `@strutvane/framework`, which talks to it only through the contracts `PermissionProvider` (so the two never import each other).

It peer-depends on [`@strutvane/framework`](https://github.com/vishwajit-vm/strutvane-framework) (`^0.5.6`, the 0.5 core train; 0.5.6 is the minimum since auth 0.5.4), so an app has exactly one kernel. Its one runtime dependency is `@simplewebauthn/server` (MIT), for passkeys. `pg`, Hono, Vitest and `better-auth` (for the deprecated adapter) are optional peers, used only by the subpaths that need them. It needs Node.js 24.3 or newer.

## What's inside

| Entry point | What you get |
|---|---|
| `@strutvane/auth` | The native identity engine (`createNativeEngine`, `createAuth`, the in-memory store, `createAuthHandler`), `definePolicy` (typed predicate builder, allow/deny, deny wins, deny by default, field rules, `explain()`), `createPermissionProvider`, the tenant resolver chain, `recordAudit`, `AuthMailerToken`, the domain-event names and the framework-agnostic middleware core. |
| `@strutvane/auth/sql` | `compileToSql`: a policy or UI filter → a parameterised, two-valued, NULL-safe Postgres `WHERE` fragment. |
| `@strutvane/auth/postgres` | The PostgreSQL identity store (`postgresAuthStore`, `postgresCounterStore`, `pgPoolClient`, `pgliteClient`, `frameworkDatabaseClient`), `withTenant`, RESTRICTIVE row-level-security and role migration SQL, `tenancyAudit` and the `findSessionSet` lint. |
| `@strutvane/auth/sqlite` | The SQLite identity store on `node:sqlite`. |
| `@strutvane/auth/better-auth` | **Deprecated** (ADR-0023): the v1 Better Auth adapter (needs `better-auth` and `pg`), to be removed in a later release. |
| `@strutvane/auth/hono`, `@strutvane/auth/node` | Auth middleware for Hono, and for `node:http` / Express (connect-style). |
| `@strutvane/auth/testing` | The identity-engine contract suite (run it against any engine) and test helpers. |
| `@strutvane/auth/provider`, `/admin`, `/commands` | The Strutvane app provider, the seeder API and the CLI commands. |

## Quick start: policies that compile to SQL

```ts
import { createPermissionProvider, definePolicy, defineSchema } from '@strutvane/auth'
import { compileToSql } from '@strutvane/auth/sql'

const invoice = defineSchema({
  table: 'invoices',
  columns: {
    ownerId: { column: 'owner_id', type: 'uuid' },
    amount: { column: 'amount', type: 'int4' },
    status: { column: 'status', type: 'text' },
    internalNotes: { column: 'internal_notes', type: 'text' },
  },
})

export const invoicePolicy = definePolicy('invoice', { schema: invoice }, ({ allow, deny, field }) => {
  allow(['viewAny', 'view'], { role: ['accountant', 'manager'] })
  allow(['view', 'update'], { when: ({ actor, row }) => row.ownerId.eq(actor.id) }) // compiles to SQL
  allow('approve', { role: 'manager', when: ({ row }) => row.amount.lte(10_000) })
  deny('delete', { when: ({ row }) => row.status.eq('paid'), name: 'paid-is-final' }) // deny wins
  field('internalNotes').readable({ role: 'manager' })
})

const permissions = createPermissionProvider([invoicePolicy]) // register under PermissionProviderToken

// One record, in memory:
await permissions.can(actor, 'invoice.update', { type: 'invoice', record })
// → { allowed: true, reason: 'allow:view|update:signed-in+when' }

// A list, in SQL (pagination counts stay correct; nothing is filtered after the fact):
const filter = await permissions.filterFor(actor, 'invoice.view', 'invoice')
const where = compileToSql(filter, invoice, { alias: 'i' })
await pool.query(`SELECT * FROM invoices i WHERE ${where.sql} LIMIT 50`, where.params)
```

`row.amout` or `row.amount.eq('x')` don't compile, and every condition is validated against the schema when the policy is defined, so mistakes surface at boot.

**Integer keys.** Generated tables and the skeleton's `users` have integer ids (`t.id()`), so `actor.id` (a string) also compares with `int4` columns: `row.ownerId.eq(actor.id)` on an `int4` `ownerId` binds the id as the integer it spells. An id that is not a canonical integer in range (`'042'`, `'4.2'`, a uuid) matches no row, in memory and in SQL (`actorIdFor`). `actor.tenantId` and `actor.attrs.*` keep their exact types. The in-memory check and the SQL select exactly the same rows: property-based tests compare them against real Postgres.

## Roles: the role map

Policies say what each model allows. The role map (the `roles` block of `config/auth.ts`, docs/07 §4.4) adds the broad, app-wide grants, so you don't repeat "admins may do everything" in every policy:

```ts
import { compileRoleMap, createPermissionProvider } from '@strutvane/auth'

const roles = compileRoleMap({
  roles: {
    admin: { permissions: ['*', 'user.update'] }, // the platform administrator
    member: {
      scope: 'tenant',
      permissions: ['*.viewAny', '*.view', '*.create', { action: '*.update', own: true }],
    },
    viewer: { scope: 'any', permissions: ['*.viewAny', '*.view'] },
    owner: { scope: 'tenant', permissions: ['*'] }, // a tenant's creator
  },
  wildcardExclude: ['user', 'session', 'role', 'membership', 'auditEvent'],
  newModelDefaults: 'inherit-role-patterns',
})
const permissions = createPermissionProvider([invoicePolicy], { roles })
```

- `'<resource>.<action>'` patterns, with `*` for either part, are allows for actors holding the role.
- `{ action, own: true }` only covers records whose `ownerId` is the actor's id. It compiles to SQL, so lists stay filtered, and it never matches on a model without a text, uuid or int4 `ownerId` field.
- `allowed = (policy allows OR role grants) AND NOT policy denies`: a policy `deny` always wins.
- Wildcards never match `wildcardExclude` resources (grant those by exact name), and inside a tenant they only reach models with a `tenantId` column, so a tenant role can never touch platform-wide data through a pattern.
- **Platform roles and tenant roles are separate.** A role without a `scope` (or `scope: 'global'`) is a platform role: its grants count only outside tenants and it is never given inside one. `'tenant'` roles are what tenant members hold. `'any'` roles live in both places; inside a tenant their grants (exact names included) reach only models with a `tenantId` column. `owner` is reserved for the tenant creator (always `'tenant'`) and `admin` for the platform (always `'global'`); a permission's own `scope` may narrow an `'any'` role, never widen a role.
- `newModelDefaults: 'admin-only'` limits models nobody names to the full `'*'` grant (partial patterns such as `'*.view'` are then a boot error).
- No roles configured: exactly the policies, deny by default. Every mistake (unknown option, malformed pattern, `own` typo) fails at boot.

In an app, write `config/auth.ts` with `defineAuthConfig` (typed, unknown keys are compile errors); the provider compiles its role map at boot. `permissions.filterableFields(actor, type)` returns the fields a client may filter and sort on (the readable fields; an unknown resource gets none). A resource with no auth policy is decided by the role map alone: an actor whose roles may view it gets every non-hidden field the app's generated `.strutvane/resources.json` lists for it (`createPermissionProvider` option `resourceFields`), anyone else none.

**Generated resources without a policy (framework 0.5.6+).** With `generatedResources: 'role-map'` in `config/auth.ts`, the framework asks the role map about every generated CRUD resource that has no policy file. Two of the rules above need the resource's columns: the tenant wildcard bound (`tenantId`) and `{ own: true }` (`ownerId`). With that opt-in, and only then, the provider reads them lazily from the framework's resource catalog (`ResourceCatalogToken`; `createPermissionProvider` option `catalog`): the table's tenant column becomes `tenantId`, its owner column `ownerId`. Without the opt-in (`'admin-only'`, the default) auth never reads the catalog, so `permissions.can()` called from your own routes or screens opens nothing new either. The framework infers the owner column: `owner_id`, else `user_id`, when it references `users`. That is a naming convention, not a declaration. Before opting in, run `node strut permissions` and check what each role would reach. A policy's schema and an explicit `schemas` entry always win. The catalog's answer is checked, never trusted blindly. Each check fails closed:

- a description of another resource is ignored, and so is one of an identity, tenancy, audit or framework table or resource type (`users`, `sessions`, `teams`, any `team_*` table, tokens, roles and permissions, the deprecated Better Auth tables), by table name and by type;
- a tenant column must be a listed text or uuid column, else the resource counts as platform-wide (no tenant wildcard reaches it);
- an owner column must be a listed text, uuid or integer column, else `own` never matches;
- integer ids past 2^31-1, values of the wrong type and non-UUID actor ids on a uuid column never match. They are refused, never answered with a server error.

Where nothing is bound under the token (the framework's v1 runtime), nothing changes: such resources have no known columns, so tenant wildcards and `own` grants on them fail closed.

**Shared tables in a teams app (`{ global: true }`, #51).** Categories, tags or countries every team reads have no tenant column. Inside a team, resource wildcards reach only tenant data, because anyone can create a team and become its `owner`. The one exception is reading a table the framework marks shared: when the framework's resource catalog describes a table as `global: true` (it was created with `{ global: true }`, meaning every team may see all of it), a team role's `'*'`, `'*.viewAny'` and `'*.view'` let it list and read that table. Nothing else changes:

- writes (`create`, `update`, `delete`, …) on shared rows stay with platform roles (`admin`) and exact grants;
- a table without a tenant column that is **not** marked global stays platform-wide, and no team-role wildcard reaches it;
- a role with `scope: 'any'` still reaches only tenant data inside a team;
- `wildcardExclude` keeps a shared table away from every wildcard, if one holds data teams shouldn't browse.

The framework must put the mark in the catalog for this to apply. With a framework that doesn't yet, team roles get 403 on `GET /api/categories` and on `?include=category`, and 422 "The selected Category id does not exist." when creating a product that references one. Grant reading by exact name instead, per shared table, to the team roles that need it:

```ts
// config/auth.ts (teams app, generatedResources: 'role-map')
roles: {
  owner: { scope: 'tenant', permissions: ['*', 'category.viewAny', 'category.view', 'tag.viewAny', 'tag.view'] },
  member: { scope: 'tenant', permissions: ['*.viewAny', '*.view', 'category.viewAny', 'category.view', 'tag.viewAny', 'tag.view'] },
},
```

The exact grants count inside the team only, never outside it, and give reading only. A policy file is the other way: `node strut make:policy Category` writes one where every signed-in user may read and only admins write (the shared table keeps the `default` template in a teams app). `node strut permissions` shows what each role gets.

## Tenancy with row-level security

```ts
import { tenantRlsSql, withTenant } from '@strutvane/auth/postgres'

// In a migration: ENABLE + FORCE RLS and a RESTRICTIVE policy with USING and WITH CHECK.
const { up } = tenantRlsSql({ table: 'app.invoices', runtimeRole: 'app_user' })

// At runtime: one transaction, tenant set with set_config(…, true), never leaked by the pool.
const rows = await withTenant(pool, tenantId, async (client) => (await client.query('SELECT * FROM app.invoices')).rows)
```

Tenants are resolved per request by a chain: `subdomainResolver`, `pathResolver`, `headerResolver` (only for callers you trust) and `sessionResolver`. The middleware refuses a request for a tenant the actor isn't a member of with 403, and Postgres RLS enforces the boundary in the database. Anonymous requests get no tenant unless you set `tenancy.allowAnonymousTenant` (`true` admits the `subdomain` and `path` resolvers; a list of resolver names is an explicit opt-in).

Run `tenancyAudit(pool)` in CI or `node strut doctor`. It flags:
- tables without RLS, or without a RESTRICTIVE `FOR ALL` policy for every role that checks the tenant column against the tenant setting in both USING and WITH CHECK;
- runtime roles that bypass RLS or own tables, directly or through role membership;
- role- or database-level defaults for the tenant setting;
- definer views and `SECURITY DEFINER` functions.

`relationKeyAudit(pool, schemas)` checks that every policy relation points at a unique key (relation fields compile to scalar subqueries). `withTenant` rejects with `TransactionAbortedError` when Postgres rolled the transaction back because a statement inside it failed and the error was caught.

## Identity: Strutvane's own engine

The default identity engine is Strutvane's own ([ADR-0023](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0023-native-identity-engine-default.md)). It covers every sign-in option the installer offers, and its only runtime dependency is `@simplewebauthn/server` for passkeys; everything else uses `node:crypto`.

| Feature (`config/auth.ts` `features`) | Default | What you get |
|---|---|---|
| `password` | on | Email + password sign-in (scrypt `ln=17`, rehash on login, timing-safe, one `invalid_credentials` for every failure), per-IP (IPv6 `/64`) and per-account limits, lockout with backoff |
| `passwordReset` | follows `password` | 60-minute single-use links, stored as keyed digests; a reset signs out everywhere and removes passkeys, TOTP and tokens (the owner is mailed the list) |
| `passwordConfirmation` | on | "Confirm your password" (3 h) before 2FA, token, passkey and session changes and impersonation |
| `registration` | off | Public sign-up (B2B apps are invite-only by default) |
| `emailVerification` | off | Signed links (`403 invalid_signature` / `signature_expired` when edited or late); password sign-in waits for the proof (account pre-hijacking protection) |
| `emailLink` | off | Passwordless links bound to the requesting browser (`__Host-` nonce; https outside local) |
| `twoFactor` | off | TOTP (RFC 6238) with 8–10 recovery codes, replay protection, "remember this device" |
| `passkeys` | off | WebAuthn: passwordless sign-in, second factor, several per user. Removing one never leaves an account without a way to sign in (below) |
| `apiTokens` | off | Personal access tokens (`svp_…`, shown once, keyed digest, abilities, expiry) |
| `teams` | off (on with tenancy; its routes exist only with tenancy) | Teams as tenants: invitations, tenant roles, last-owner guard, switching rotates the session |
| `impersonation` | off | Global `admin` only, after confirmation, never another admin, audited with actor and subject; leaving signs out |

A switched-off feature has no routes (the same 404 as an unknown path) and its services refuse too. Every secret (session ids, reset and email-link tokens, recovery codes, PATs, invitations) is stored only as an HMAC under `APP_KEY`. Cookies are `__Host-` on https. Error codes are lowercase `snake_case`, and field issues are `{ path, field, code, message }`.

```ts
import { createNativeEngine } from '@strutvane/auth'
import { pgPoolClient, postgresAuthStore, postgresCounterStore } from '@strutvane/auth/postgres'

const db = pgPoolClient(pool) // a node-postgres Pool; the tables come from `node strut migrate`
const engine = createNativeEngine({
  baseURL: 'https://app.example.com',
  appKey: process.env.APP_KEY, // required with a persistent store
  store: postgresAuthStore(db),
  counters: postgresCounterStore(db), // rate limits shared by every instance
  config: { features: { twoFactor: true, emailVerification: true } },
  mailer: { send: (mail) => queue.push('auth-mail', mail) }, // every mail carries one secret link
})

const { actor } = await engine.authenticate(request) // never throws; anonymous on any doubt
await engine.auth.twoFactor.enable(req) // the full engine, for your own routes and screens
```

**Stores.** The engine reads and writes only through a store port with atomic single-use and guard operations:

| Store | Entry point | Use |
|---|---|---|
| PostgreSQL | `@strutvane/auth/postgres`: `postgresAuthStore`, `postgresCounterStore` over `pgPoolClient(pool)`, `pgliteClient(db)` or `frameworkDatabaseClient(app.make(DatabaseToken))` | Production. In an app it shares the framework's `Database` |
| SQLite | `@strutvane/auth/sqlite`: `sqliteAuthStore`, `sqliteCounterStore` on `node:sqlite` | SQLite apps (the app's own database file) |
| MySQL, MariaDB | Chosen by the provider: on the app's ORM connection (`DatabaseConnectionToken`) | MySQL and MariaDB apps (the installer's default database) |
| Memory | `memoryAuthStore`, `memoryCounterStore` | Tests and demos |

The ORM-backed store plugs in at the same port once the framework ORM lands: it implements the 46 store methods over the same tables and passes the same store contract (`test/engine/store-contract.test.ts`).

**Tables.** Your app owns its `users` table (the skeleton's `create_users_table` migration: an auto-increment `id`, `name`, `email`, `email_verified_at`, `password`, timestamps). Auth never creates or alters a table at runtime. It ships two ordinary Schema-builder migrations in `migrations/`, which run on MySQL, MariaDB, PostgreSQL and SQLite:

1. `add_auth_columns_to_users_table` adds `two_factor_secret` (ciphertext), `two_factor_confirmed_at`, `two_factor_last_step` and `current_team_id` to `users`;
2. `create_auth_tables` creates auth's own tables, all `internal` (no generic CRUD API): `user_roles`, `auth_sessions`, `auth_one_time_tokens`, `two_factor_recovery_codes`, `passkeys`, `personal_access_tokens`, `teams`, `team_members`, `team_invitations`, `auth_counters`.

`node strut auth:migration` copies them into `database/migrations` (a file that is already there is never overwritten), `node strut migrate` runs them and `migrate:rollback` undoes them. From code: `copyAuthMigrations(dir)`, `AUTH_MIGRATIONS`, `authMigrationsDirectory()`. User ids are the `users` table's integer key, as decimal strings (`'42'`).

Every engine implements `IdentityEngine`, so the provider, the middleware and the tenancy layer don't care which one runs. `@strutvane/auth/testing` holds the contract suite, which runs against the native engine and the deprecated Better Auth adapter.

### Middleware outside a Strutvane app

```ts
import { Hono } from 'hono'
import { sessionResolver } from '@strutvane/auth'
import { type AuthVariables, authMiddleware } from '@strutvane/auth/hono'

const app = new Hono<{ Variables: AuthVariables }>()
app.use(authMiddleware({ engine, tenancy: { resolvers: [sessionResolver()] } }))
app.get('/me', (c) => c.json(c.get('actor')))
```

Per-IP rate limits need the socket peer address (`attachRequestMeta`, done by the `/node` and `/hono` adapters, or `clientAddress` on the `http.onRequest` hook). A request without one counts against a single shared fallback bucket, and the engine warns once through its `logger`.

## In a Strutvane app

The app lists the provider in `bootstrap/providers.ts` (`import auth from '@strutvane/auth/provider'`, then `auth` in the list). An app created with sign-in has it already (the skeleton writes it); for any other app:

```bash
node strut add auth        # installs @strutvane/auth with the app's package manager and checks it fits the framework
node strut install:auth    # registers the provider, copies the migrations, writes config/auth.ts if missing
node strut migrate
```

`install:auth` is auth's own command, so it also works when the package was installed some other way (`npm install @strutvane/auth`); running it again changes nothing. `node strut add auth` does not run it for you yet, because auth ships it as a command rather than as a `strutvane.installer`.

The provider connects to the app only through the framework kernel (container tokens, hooks, events), never by importing another product package:

- **Settings:** auth reads `config/auth.ts` from the app's config tree, so the app registers it in `config/index.ts` (`import authSettings from './auth.ts'`, then `auth: defineConfig(() => authSettings)`; the skeleton does). A `config/auth.ts` that exists but was never registered stops the boot with `auth_config_not_loaded` and that fix, instead of running with the package defaults. Teams are read the way the framework's ORM reads them: `tenancy` from the config tree when the app lists it, else `config/tenancy.ts`, so auth and the ORM always agree.
- **URLs:** the auth endpoints live under the API base, `/api/auth/*` by default, like Laravel (`config/api.ts` `prefix`, plus `version` only when the app sets one: `prefix: '/api/v1'` or `version: 'v1'` gives `/api/v1/auth/*`). The UI calls `{apiUrl}/auth/*` with `VITE_API_URL=/api`.
- **Policies:** `app/policies/*.policy.ts` may hold both styles. Framework policies (a class with `viewAny`, `view`, `create`, `update`, `delete`, `before`: what the skeleton and `make:migration` write) belong to the framework's gate and `ResourceController`; auth leaves them alone. `definePolicy(...)` files are auth's: compiled to SQL for lists and checked in memory for one record. Any other export fails the boot with `invalid_policy_file` and the fix.

- **Engine and store:** the native engine on the app's database. On PostgreSQL it uses the framework's `Database` (`DatabaseToken`) when the app binds one, so there is one pool; otherwise a small pool of its own on the same database. On SQLite it uses the same database file. It needs `APP_KEY` and the migrated tables, and boot fails with the fix named when either is missing. On MySQL and MariaDB it runs on the framework's own ORM connection (`DatabaseConnectionToken`), so there is one pool. Auth never falls back to memory once a database is configured: an engine it has no store for, a missing driver package or missing tables stop the boot with the fix. Keep accounts in memory only by asking for it, `session: { driver: 'memory' }`, in tests; production refuses it (and refuses an app with no database at all). `config/database.ts` may be the skeleton's file: a framework `defineConfig((env) => …)` with the flat keys (`default: 'pgsql' | 'sqlite' | …`, `host`, `port`, `database` = the database or SQLite file, `username`, `sslmode`, `test_database`). Auth reads it the way the framework does: the file is built from `.env`, `DB_PASSWORD` and `DB_URL` come from the environment the app booted with (the framework's `app.env()`: the process environment over `.env`, so a password kept only in `.env` works), `DB_TEST_DATABASE` is used under `APP_ENV=testing`, and the framework's TLS rules apply (plaintext to another machine is refused in production). The app server, `node strut auth:*` commands and seeders therefore all open the same database as `node strut migrate`.
- **One cookie-name source (#105):** in `register()` the provider binds `SessionCookieToken` from `config/session.ts` `cookie` (default `strutvane_session`, `__Host-` on https). The engine names its session cookie from that same value, and the framework's CSRF check reads the token. A token bound elsewhere is followed, and a name the engine can't set fails the boot.
- **Permissions:** loads `app/policies/*.policy.ts` at boot, combines them with the role map of `config/auth.ts` (`roles`, `wildcardExclude`, `newModelDefaults`; see "Roles") and binds `PermissionProviderToken` (deny-by-default). Platform role names are the role map's platform roles (plus `admin`), tenant role names its tenant roles (plus `owner`, the role that manages a team); without a role map, `rolePreset` (`admin-member`, `admin-manager-member-viewer`) gives the platform roles and `owner` plus the preset's other roles as tenant roles.
- **Field rules:** `field('amount').readable({ role })` and `.writable({ role })` are enforced on every API record through the framework's `resource.serialize` and `resource.beforeWrite` hooks; filters, sorts and search on unreadable fields are refused through `filterableFields`.
- **Identity on every request:** an `http.onRequest` hook (`auth.identity`) resolves the actor (and, with `config/tenancy.ts` `enabled: true`, the tenant from the session). `X-Tenant-Id` (or the name in `config/tenancy.ts` `header`, one name for both uses) picks a tenant only for tenant-less service actors, never for a browser session; for a personal access token it can only confirm the one team the token is bound to (see API tokens). The hook's `clientAddress` keys the per-IP limits; set `auth.trustedProxies` behind a reverse proxy.
- **Routes** under `{api}/auth` (by default `/api/auth`):
  - the engine's own routes, under Laravel Fortify's names: `POST /login`, `/logout`, `/register`, `/forgot-password`, `/reset-password`, `/two-factor-challenge`, `/email-link`, `GET /email/verify/:id/:hash` (a page with a confirm button; its `POST` verifies), `/user`, `/user/sessions`, `/user/password`, `/user/confirm-password`, `/user/two-factor-authentication`, `/user/passkeys`, `/user/api-tokens`, `/teams/…` (incl. `GET /teams/:team/invitations` and `DELETE /teams/:team/invitations/:id` for the team's owners: pending invitations, never their tokens), `/team-invitations/:token` (the page the invitation mail links to, below), `/impersonate/…`. Each exists only while its feature is on;
  - the v1 endpoints, kept so existing clients keep working: `POST /sign-up` (only with `registration`), `/sign-in`, `/sign-out`, `GET /me`, and with tenancy `POST|GET /tenants`, `POST /switch-tenant` and the member endpoints `GET|POST /tenants/:id/members`, `DELETE /tenants/:id/members/:userId`.

  Unsafe requests must come from the app's own origin (on top of the framework's CSRF check), bodies must be `application/json` and are cut off at 16 KiB, and failures are RFC 9457 problems in the framework's one shape: a `type` URI, the catalog title, `status`, `code`, `instance` (the path), `issues` + `fieldErrors` for field problems, and `traceId` when the framework passes the request id to the hook.
- **Team invitations:** the mail links to `{api}/auth/team-invitations/<token>` unless `config/auth.ts` sets `links.invitationPath` (a plain path on the app, for a screen of your own). Opening the link only shows a page (mail scanners open every link): signed out, it says to sign in with the invited address; signed in, it shows one button that accepts. The invitation is bound to the invited address and single use; scripts can `POST` the same URL (JSON answer: the team) or `POST /team-invitations/accept { token }`.
- **Tenants are teams.** A tenant's creator is its `owner`, held inside that tenant only (`owner` is never a platform role, and `admin` never a tenant role). The last owner can be neither removed nor demoted: the guard is one atomic store operation. Teams created by early 0.2 pre-releases held `admin`; a persistent store moves them to `owner` on boot.
- **Seed admin:** the `seedAdmin` account is created once at boot, and its role (`seedAdmin.role`, default `admin`) is stored with the account (`user_roles`). Self-registered users get `defaultRoles`.
- **Mail:** bind a mailer under `AuthMailerToken` (`{ send(mail) }`); an app created with sign-in binds one (`app/providers/auth-mail.provider.ts`). Without one, mails are dropped with a warning that names only the mail kind, never the link.
- **Credentials epoch (0.5.7):** a password change or reset, a second-factor reset and a sign-out everywhere raise the account's `users.credentials_epoch`. Every session and API token records the epoch it was issued under and works only while it is the account's current one, so a credential issued by a request that was still running when the change was made stops working too. The session that made a settings password change carries on with the new epoch. Upgrading an existing app: `node strut auth:migration` then `node strut migrate` adds the column (`users`, `auth_sessions`, `personal_access_tokens`); until then revocation works as before, by deleting, and the app logs one warning. A custom `AuthStore` adds `bumpCredentialsEpoch` and stores `credentialsEpoch` on users, sessions and tokens (both optional: without them the check is skipped).
- **API tokens** (`apiTokens` on): `Authorization: Bearer svp_…` authenticates every route as the token's user, with their platform roles, outside any team. In a teams app a token reaches team data only when it was created **bound to one team** (`node strut auth:token:create <email> --name <name> --team <slug>`, or `createToken({ team })` in the admin API; the account must be a member then). A bound token acts in that team only, with the membership's role only (never a platform role inside a team); `X-Tenant-Id` is optional and any other team is refused (403). Membership is checked on every request, and a token holds only the membership it was bound through: when the membership ends (removed by an owner, left, `auth.system.removeMember`) its tokens bound to that team are deleted, and a member added back needs a new token (an old one stays refused, 403). A token bound to a team never gets platform roles, even if the app later turns teams off. An unbound token, which includes every token made before 0.5.3 and every token made in the settings screen, reaches no team: with a team in `X-Tenant-Id` it is refused (403), without one it acts outside any team. A token cannot manage a team (members, invitations): that needs a signed-in session. Binding needs the nullable columns `personal_access_tokens.team_id` and `team_member_seq` (0.5.3): after upgrading run `node strut auth:migration`, then `node strut migrate`. A bearer request never falls back to the session cookie: a missing, wrong, expired or revoked token is an anonymous request. The token's abilities travel with the actor (`attrs.tokenAbilities`) as a ceiling: `PermissionProviderToken` allows an action only when the policy or role map allows it AND an ability covers it (`*`, `invoice.*`, `invoice.view`; Sanctum's `policy AND tokenCan`). The framework's own policy gate (`ResourceController`, class policies) does not read token abilities yet, so a token limited to some abilities is refused on the app's routes with 403 `insufficient_token_ability` (fail closed); a token with every ability (`*`, the default) works everywhere its user may go. The auth API's own `GET {api}/auth/api/me` answers for any valid token.
- **Domain events** on the framework event bus: `auth.user.registered`, `auth.login.succeeded`, `auth.login.failed`, `auth.lockout`, `auth.logout`, `auth.password.changed`, `auth.email.verified`, `auth.two_factor.enabled|disabled`, `auth.passkey.added|removed`, `auth.token.created|revoked`, `auth.session.revoked`, `auth.role.assigned`, `auth.impersonation.started|stopped`, and `tenant.created`, `tenant.switched`, `tenant.invitation.created|accepted|revoked`, `tenant.member.changed` (`AUTH_DOMAIN_EVENTS`). Payloads carry ids and enums only, with no IP address. The actor is the user (or the impersonating admin), and `tenant.*` events carry the tenant.
- **First admin (seeder):** `createFirstAdmin(db, { email, name?, password?, role? })` from `@strutvane/auth` runs on the seeder's own connection (`SeedContext.db`), so it works on every engine. It creates the account once (email verified, role `admin` by default). Without `password` it returns a generated `oneTimePassword` to show once; nothing is logged or written to a file. If it was never seen, set a new one with `node strut auth:user:password <email>`. It refuses, changing nothing, with `FirstAdminError` codes `first_admin_exists` (re-seeding is safe), `email_taken` (an existing account is never promoted), `validation_failed` and `auth_tables_missing`:

  ```ts
  // database/seeders/admin.seeder.ts
  import { createFirstAdmin, FirstAdminError } from '@strutvane/auth'
  import { defineSeeder } from '@strutvane/framework/database'

  export default defineSeeder({
    async run({ db }) {
      try {
        const admin = await createFirstAdmin(db, { email: 'owner@acme.test' })
        process.stdout.write(`Admin ${admin.email}, one-time password: ${admin.oneTimePassword}\n`)
      } catch (error) {
        if (error instanceof FirstAdminError && error.code === 'first_admin_exists') return
        throw error
      }
    },
  })
  ```
- **Scripts and seeders:** `openIdentityAdmin()` from `@strutvane/auth/admin` builds the same engine from the project's `.env` and `config/`, and offers idempotent `ensureUser`, `ensureTenant` and `setMember`, plus `setPassword({ email, password })` (what `auth:user:password` runs):

  ```ts
  const idp = await openIdentityAdmin()
  try {
    await idp.ensureTenant({ name: 'Acme', slug: 'acme', ownerEmail: 'olivia@acme.test' })
    await idp.setMember({ tenant: 'acme', email: 'vic@acme.test', role: 'member' })
  } finally {
    await idp.close()
  }
  ```
- **Commands:** `node strut add auth` installs the package; then `install:auth [--kit <kit>]` (registers the provider, copies the migrations, writes `config/auth.ts` for the kit if missing), `auth:kit [kit]` (see Auth kits), `auth:migration` (copies the migrations), `auth:user:create --email <email> [--name] [--role <role>]… [--verified] [--password-env VAR]` (an account that can sign in: `--role` gives it roles from `config/auth.ts`, an unknown one is refused before anything is written; `--verified` marks the email as confirmed, so email verification does not hold its first sign-in, and without it the command says so; `--name` defaults to the part before the @; the password is asked twice, hidden, in a terminal or read from that environment variable, never a flag), `auth:user:password <email>` (below), `auth:recover` (below), `auth:token:create <email> --name <name> [--ability <pattern>]… [--expires-in-days N] [--team <slug|id>]` (a personal access token from the server, like Sanctum's `createToken`: the same rules as the settings route, printed once on its own line, or as `data.plainText` with `--json`; `--team` binds it to one of the account's teams, see API tokens), `auth:token:list <email>` (ids, names, abilities, bound team, dates; never a token), `auth:token:revoke <email> <id>`, `tenant:create --name --slug --owner <email>` and `tenant:member:add --tenant <slug> --email --role` (teams only: listed by `node strut list` only when `config/tenancy.ts` says `enabled: true`, and in an app with teams off they change nothing, exit 3 and say how to turn teams on: `features.teams: true` in `config/auth.ts` and `enabled: true` in `config/tenancy.ts`). In a teams app `auth:user:create` says when the new account is in no team yet. **Root:** every command that opens the app's database (`auth:user:create`, `auth:user:password`, `auth:token:create`, `auth:token:list`, `auth:token:revoke`, `tenant:create`, `tenant:member:add`, `auth:recover`, `auth:kit`) refuses to run as root (exit 3) before opening anything: the SQLite journal, WAL and log files they create would belong to root, and the app could no longer write them. Run them as the app's user (`sudo -u <app-user> node strut …`), or pass `--allow-root` when the app itself runs as root (they then warn).
- **Set a password: `node strut auth:user:password <email>`** (or `--email <email>`). For an account that already exists, for example the first admin whose one-time password was never shown, or anyone locked out of a local app:

  ```text
  node strut auth:user:password admin@example.com                               # asks twice, nothing shown as you type
  node strut auth:user:password admin@example.com --password-env ADMIN_PASSWORD # scripts and CI
  ```

  - **Where the password comes from:** `--password-env <VAR>` (the NAME of an environment variable) when given; otherwise, in a terminal, a hidden prompt asked twice (both must match); otherwise the command stops and says to use `--password-env`. The password is never a flag (shell history, process lists) and is never printed or returned. A `--password-env` NAME that one of the project's `.env` files (`.env`, `.env.*`, `.env.example` included) also defines is refused (exit 2) before the value is used: the CLI loads those files into the environment, so the password could be coming from a file next to the app instead of from this run. Use a name no `.env` file defines and set it only for the command (for example from a secret manager).
  - **Rules:** the same as sign-up and `auth:user:create` (`passwords.min` / `max`, the common-password check, and the app's breach check if it configures one). A refused password changes nothing and the message says why (`at least 12 characters`, …).
  - **What changes with it:** every session of the account (remembered sign-ins too) and every personal access token is revoked, as are outstanding reset and email links and remembered devices, so other devices are signed out; a password lockout on the account is lifted; `auth.password.changed` is published with `via: 'system'` and the owner gets the `password-changed` mail (`via: 'system'`) listing what was removed. For that the command boots the app for its mailer and event bus, so the mail goes out through the app's own mailer and the app's listeners see the events; when the app has no mailer bound, or does not boot, the password is still set and the command says the owner was not mailed, and why. Passkeys and the authenticator app (TOTP) stay: the operator knows the new password too, so the second factor still has to stand behind it.
  - **Exit codes:** 2 usage (no email, an empty variable, no terminal), 3 refused (unknown email, a refused password, the two entries differ, an app that keeps accounts in memory), 5 database unreachable, 130 cancelled (Ctrl+C).
  - Native engine only (the deprecated Better Auth identity uses its password reset). There is no "must change at next sign-in" flag yet (forced password change, #29).

- **Get back in: `node strut auth:recover`** ([RFC-0030](https://github.com/vishwajit-vm/strutvane/blob/main/docs/rfcs/0030-auth-kits-optional-auth-and-recovery.md) §5). Account recovery for whoever holds the server's terminal, like `php artisan tinker` but guided and audited. In a terminal, without flags, it lists the platform admins and asks what to do:

  ```text
  node strut auth:recover                                                      # guided
  node strut auth:recover --list [--team acme]                                 # platform admins, or a team's owners
  node strut auth:recover --email ada@example.com --reset-password             # new password, asked twice, hidden
  node strut auth:recover --email ada@example.com --reset-2fa --sign-out --yes # remove 2FA, recovery codes, passkeys
  node strut auth:recover --create-admin --email ops@example.com --password-stdin --yes < secret.txt
  ```

  - **Who counts as an admin:** the global role `admin`. A team's owners (team role `owner`) are listed with `--team <slug|id>`, in an app with teams on.
  - **Passwords** come from the hidden prompt (`--reset-password`), `--password-env <VAR>` (the variable is removed from the process once read; a NAME a `.env` file also defines is refused, as for `auth:user:password`) or the first line of piped input (`--password-stdin`), never a flag. A password reset goes through `auth:user:password`'s path and a new admin through `auth:user:create`'s (global role `admin`, email confirmed; an existing account is never promoted).
  - **`--reset-2fa`** removes the authenticator app, recovery codes and every passkey, and signs every session and API token out; the account enrolls again. Pending enrollments end too: a TOTP secret not yet confirmed, a passkey registration started, and an enrollment request that was still running (it is taken back when it finishes, because its session is gone). On an account that would be left with no way in (no password, email links off) it is refused unless the same run sets a password. **`--sign-out`** ends every session (remembered ones too) and revokes every API token, keeping every factor.
  - **Before anything changes** it names the database and `APP_ENV`, shows the plan and asks to confirm; outside a terminal a change needs `--yes`, and without enough flags it refuses (exit 2) and lists the ones it needs. Stored names and emails are printed (and returned with `--json`) with control, bidirectional and other invisible characters replaced by `?`. `--password-stdin` refuses a line that was cut at the input limit or holds control characters or non-UTF-8 bytes (save the file as UTF-8), and drops a byte order mark; it waits at most 30 seconds for the line (a pipe whose writer never writes is refused, exit 2).
  - **Root:** run as root it refuses (exit 3) before opening anything, like the other commands that open the database (one shared check): the audit log and SQLite journal files it creates would belong to root, and the app could no longer write them. Run it as the app's user (`sudo -u <app-user> node strut auth:recover`), or pass `--allow-root` when the app itself runs as root (it then warns).
  - **Audit:** every change writes an `auth.recover` record (actions, the account's id, counts, the operating-system user and host; never an email or secret) to `storage/logs/auth_audit.log` (every level, so `LOG_LEVEL` can't drop it) and to the app's default log channel at `warning`. A run that may change something boots the app for its mailer and event bus (listing does not): the owner gets the same mail as for a change made in the app (`credentials-removed`, `password-changed`), and the revocations reach the app's listeners as `auth.session.revoked`, `auth.token.revoked`, `auth.two_factor.disabled` and `auth.passkey.removed`. When the app has no mailer, or does not boot, the change still goes ahead and the command says the owner was **not** mailed, and why. A run that stops part way says which actions happened, writes the record with `partial: true` and exits 1.
  - **Exit codes:** 1 done but the audit record could not be written, 2 usage, 3 refused (unknown account, refused password, no way in, cancelled), 4 the email already has an account, 5 database unreachable, 130 cancelled (Ctrl+C). Native engine only.

## Auth kits: pick what you need, switch later

An app picks one of four kits: presets of the sign-in switches in `config/auth.ts` (RFC-0030). A kit is a starting point, not a mode: auth only ever reads the switches. The table is data in `@strutvane/auth/kits` (`AUTH_KITS`, `kitFeatures(kit, answers)`), which the installer reads too.

| Switch | `api` (Sanctum) | `headless` (Fortify) | `basic` (Breeze) | `full` (Jetstream, default) |
|---|---|---|---|---|
| password | on | sign-in method | sign-in method | sign-in method |
| emailLink | off | sign-in method | sign-in method | sign-in method |
| registration | off | asked (off) | asked (off) | asked (off) |
| emailVerification | off | on | on | on |
| passwordConfirmation | on | on | on | on |
| twoFactor | off | on | off | on |
| passkeys | off | on | off | on |
| apiTokens | on | on | off | on |
| browserSessions | off | on | off | on |
| teams | off | asked (off) | off | asked (off) |
| impersonation | off | off | off | off |
| screens | off | off | on | on |

"Asked" switches stay off unless you say yes (public sign-up and teams are never opened by default). "Sign-in method" is password, email links or both (default: password). Teams also follow `config/tenancy.ts`: tenancy on turns teams on whatever the kit says.

```bash
node strut install:auth --kit api     # a new config/auth.ts with the api kit (default: full)
node strut auth:kit                   # which kit, which switches, what overrides them
node strut auth:kit full              # switch up: writes the switches, copies missing migrations
node strut auth:kit basic --pretend   # switch down: the plan and what it affects, nothing changed
node strut auth:kit basic --confirm   # switch down outside a terminal (in one, you type the kit name)
```

- **Only the `features` object changes**, value by value, with a marker comment naming the kit; every other line of the file stays. A file it can't edit safely (a spread, an expression) is left alone and the block to paste is printed.
- **Switching down fails closed.** It counts what is affected first, and refuses (changing nothing) when teams exist and teams would turn off, or when any account would be left with no way to sign in. Two-factor secrets and passkeys are kept, unused, so switching back restores them; the statements that would delete them are printed for you to run after a backup. API tokens are revoked when API tokens turn off, because a token left in place would work again the day they turn back on.
- **Switches you changed by hand are kept** (and listed) unless you pass `--reset-custom`. A switch the kit leaves to you (sign-up, teams, the sign-in method) keeps its value.
- **`GET {api}/auth/features`** answers which features are on (booleans, the same for every caller; teams only when they are served; a `recoveryHint` naming `node strut auth:recover` only under `APP_ENV=local` or `development`). `@strutvane/ui` reads it to pick its screens; `screens: false` means the app brings its own.
- **New switches:** `browserSessions` (the sessions page, `/user/sessions` and `/user/other-sessions`; on by default, so older apps keep it) and `screens` (read by ui only). `passkeys` no longer needs a `passkeys` block: without one the relying party is `APP_URL` (its host and origin).
- As root it refuses (exit 3) unless `--allow-root`, like the other commands that open the database.
- Exit codes: 2 unknown kit, 3 refused or not confirmed, 5 database unreachable, 130 cancelled.

## Migrating from v1 (Better Auth → native)

Version 0.2 makes the native engine the default ([ADR-0023](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0023-native-identity-engine-default.md)). The Better Auth adapter still exists, deprecated, at `@strutvane/auth/better-auth`. It prints one `DeprecationWarning` (code `STRUTVANE_AUTH_BETTER_AUTH`) and will be removed in a later release. These v1 findings remain open on it: raw session and reset tokens in the database, a `__Secure-` (not `__Host-`) cookie, no session rotation on tenant switch, `trustedOrigins` not passed through, and `session.idleMinutes` ignored.

To move an app:

1. **Set `APP_KEY`** (`node strut key:generate`). `AUTH_SECRET` and `secret` are no longer used by the native engine.
2. **Create the tables:** `node strut auth:migration` copies the two migrations into `database/migrations`, then `node strut migrate` runs them. They need the app's `users` table (the skeleton's migration). The Better Auth tables (`"user"`, `"session"`, `"organization"`, …) are not touched; the v1 package migration now lives in `migrations-better-auth/`.
3. **Move the accounts.** Password hashes are not carried over automatically (no `LegacyVerifier` for Better Auth's scrypt format ships), so every user sets a new password through `forgot-password`. Create the accounts with `openIdentityAdmin().ensureUser` or `auth:user:create`, and teams with `ensureTenant` / `setMember`.
4. **Roles:** a tenant's creator is `owner`, as in v1. Give your tenant roles `scope: 'tenant'` in the role map: roles without a scope are platform roles.
5. **Codes:** every code is lowercase `snake_case`, as in `@strutvane/framework` 0.2 (CONSISTENCY #123). Identity errors: `invalid_credentials`, `validation_failed`, …, and two are new: `two_factor_required` and `email_not_verified`. Problems from the provider and middleware: `forbidden`, `not_found`, `tenant_required`, `malformed_request`, `unsupported_media_type`, `payload_too_large`, and `invalid_filter` for a filter that fails validation (`InvalidFilterError`). Findings from `tenancyAudit`, `findSessionSet` and `relationKeyAudit` too: `rls_disabled`, `rls_not_forced`, `no_restrictive_policy`, `runtime_role_bypasses_rls`, `runtime_role_owns_table`, `definer_view`, `security_definer_function`, `tenant_setting_default`, `session_set`, `session_set_config`, `set_local`, `persistent_set`, `session_reset`, `relation_table_missing`, `relation_key_not_unique`. Update any client or CI script that compares the old uppercase names. Field issues carry `field`, the dotted path (`members.2.email`), next to `path`.
6. **Cookies:** the session cookie is `strutvane_session` (`__Host-strutvane_session` on https). Everyone signs in again once.
7. **Features:** switch sign-in options on in `config/auth.ts` `features`. Public `registration` stays off unless it is `true`.
8. **Keeping Better Auth for now:** set `identity: 'better-auth'` (with `session.driver: 'database'`, PostgreSQL, `secret`). The deprecation notice reminds you.

## Security notes


- **Deny by default, deny wins, fail closed.** No matching rule denies. A record missing a field the policy needs throws instead of guessing. Without a record, record-dependent actions are denied (`record-required:<rule>`).
- **NULL-safe, two-valued semantics (ADR-0008).** `ne` matches rows with no value, so `deny … when status ne 'draft'` also protects rows without a status. A null actor attribute never matches null rows, and in allow rules it never widens access either: under `ne`, `nin` or `not` the condition part binds to "no match".
- **Records must be well-typed.** A loaded value that doesn't fit its column type (a `bigint` read as a string, `0`/`1` for a boolean, a non-canonical uuid) makes `can()` throw instead of guessing.
- **Hidden fields stay hidden.** `maskRecord` copies only readable schema fields. Validate untrusted filters and sorts with `validateFilter(filter, schema, { allowedFields: policy.filterableFields(actor) })`, so a field the actor can't read can't be probed one comparison at a time. Pass `maskFor: policy` to `diffChanges` / `recordAudit` to redact those fields in audit diffs.
- **Role lists are explicit.** `role: []` is a definition error, never "everyone". A tenant member's roles match only tenant grants, so a grant written for a platform role never reaches someone who created their own tenant.
- **Text compares bytewise in SQL** (`COLLATE "C"`), so case- or accent-insensitive column collations can't make SQL disagree with in-memory checks. Build indexes used by policy filters `COLLATE "C"`, or set `textCollation: 'database'` if every text column is deterministic.
- **No value ever reaches SQL text.** Values are typed parameters, identifiers come only from the schema and are pattern-checked, and text search never uses `LIKE`.
- **Untrusted filters are bounded**: node count, depth, list length and string length are capped before any work is done.
- **Rate limits can't be bypassed with a forged `X-Forwarded-For`.** The client IP comes from the socket peer and only trusted proxies are believed. Sign-in is limited per IP (IPv6 per `/64`) and per account. Requests without a known IP share one fallback bucket instead of skipping the limit. Keys are counted in order and counting stops at the first refusal, so an attempt the IP limit already refused never counts against the account (or its lockout): one limited client can't keep someone else's account locked. The in-memory store evicts expired windows first and never evicts per-account counters before per-IP ones.
- **Sessions:** the cookie holds a random id and the database holds only its keyed digest. A new session on every sign-in (no fixation) and on every privilege change (team creation and switch). Idle (2 h) and absolute (12 h) timeouts, and server-side revocation. A password reset (and the first mailbox proof of a never-verified account) revokes every session, token and outstanding link and removes passkeys and TOTP. Common passwords (the built-in offline list, ignoring case and spaces, and one-character repeats) are refused wherever a password is set, by default (decision #142); `passwords: { rejectCommon: false }` in `config/auth.ts` turns that off, and a `passwordCheck` given to `createAuth()` (for example `rangeBreachCheck`) replaces it. A password change in settings revokes other sessions and tokens and keeps passkeys and TOTP unless `passwords.keepSecondFactorsOnChange: false`. Reset, email-link and sign-up requests do the same work for unknown accounts and answer the same. Deleting a user removes its auth rows in the same transaction (`deleteUserAuthRows` for code that deletes users directly). Every cookie feature needs an https `appUrl` outside local development. On https, cookies are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Lax`. A session whose stored sign-in method this version does not know (written by a newer auth before a rollback) still loads: its method reads as `'unknown'` (in `state()` and the sessions list), which nothing trusts more than a known method, and the store logs one warning per value through the framework logger.
- **Keep a way to sign in:** removing a passkey (`DELETE /user/passkeys/:id`) is refused with 409 `last_sign_in_method`, removing nothing, when it is the account's last way to sign in: no password (counted only while password sign-in is on) and no other passkey. With email links on, every account keeps that way in, so the guard does not apply. The check and the delete are one atomic store operation (locks on the user's row and the passkey rows it decides from, at any database isolation level), so two removals at once cannot both pass. A password reset by email does not count as a way in. Operators go through the same guard: `auth.system.removePasskey({ userId, passkeyId })` answers `'last-sign-in-method'`, and only an explicit `allowLastSignInMethod: true` removes the last way in, under the same lock, and answers `'ok-last'` (then give the user a way back, for example `node strut auth:user:password`). A custom `AuthStore` without `deletePasskeyKeepingSignIn` fails closed: user removals are refused.
- **Cross-origin requests are refused by default.** The state-changing auth endpoints accept an `Origin` only when it is the app URL, the request's own origin or one in `auth.trustedOrigins`. That list covers sign-in and the other calls made before a session exists. Every later write carries the session cookie, so the framework's CSRF check (which runs first) also needs its token and, since framework 0.5, an `Origin` the framework trusts. A front end on another origin goes in both lists: `trustedOrigins` in `config/auth.ts`, and `.withMiddleware((m) => m.validateCsrfTokens({ origins: ['https://spa.example.com'] }))` in `bootstrap/app.ts`. Otherwise it can sign in but gets 419 `csrf_token_mismatch` on its next write ([`test/csrf-origins.test.ts`](test/csrf-origins.test.ts)).
- **Invitation links carry a secret in the path.** `{api}/auth/team-invitations/<token>` is a single-use, address-bound secret. Auth never writes it to its own logs (route failures name the route pattern, `/team-invitations/:token`), and problem answers replace it with `{token}` in `instance`. Configure your reverse proxy, load balancer and CDN access logs to redact that path segment (for example rewrite `/team-invitations/[^/?]+` to `/team-invitations/{token}`) or drop those paths from the logs. The framework's own request log is tracked in [framework#56](https://github.com/vishwajit-vm/strutvane-framework/issues/56).
- **Audit records redact** passwords, tokens and secrets (plus any fields you name), keeping only the fact that they changed.
- Attack-style tests (IDOR, role tampering, cross-tenant CRUD, header spoofing, SQL injection, session fixation, hostile filters) run on every CI build. See [`test/vapt.test.ts`](test/vapt.test.ts) and [`test/security-regressions.test.ts`](test/security-regressions.test.ts).

## Not built yet

- Screens beyond what `@strutvane/ui` draws: ui has sign-in, email verification, forgot and reset password and the password re-prompt; the two-factor challenge, account settings (sessions, passkeys, API tokens, two-factor setup) and team management (create, members, invitations) have no screens yet; teams work through the API, the CLI and the invitation page above. Also: email change, and the `tokens:prune` and `auth:clear-resets` commands.
- A `strutvane.installer`, so that `node strut add auth` also does what `install:auth` does.
- Hashing and signing through the framework's `Hash` and keyring, and `APP_PREVIOUS_KEYS` (key rotation without signing everyone out). The framework doesn't provide these yet, so the engine uses its own scrypt hasher and HKDF key ring behind the same ports.
- A forced password change for generated admin passwords (CONSISTENCY #29), and impersonation by the `impersonate` ability instead of the `admin` role (#70).
- An ORM-model-backed store for every engine (the SQL stores above implement the port directly).
- OIDC/SAML SSO and SCIM (the planned `sso` add-on).
- Social sign-in through auth itself. [`@strutvane/social-login`](https://github.com/vishwajit-vm/strutvane-social-login) exists as its own add-on, but auth doesn't provide the `SocialAccounts` contract it asks for yet, so the app writes that small adapter over its identity tables (see that package's README).
- Schema-per-tenant and database-per-tenant strategies (only `shared` + RLS is implemented).

## Installation

```bash
npm install @strutvane/auth @strutvane/framework
# optional: pg (PostgreSQL), hono (the Hono middleware)
```

## Development

```bash
npm install
npm run ci                 # lint, typecheck, unit/property/PGlite/type tests with coverage, build
npm run test:integration   # real PostgreSQL 18 in a throwaway Docker container
```

| Script | What it does |
|---|---|
| `lint` / `format` | Biome check / auto-fix |
| `typecheck` | `tsc --noEmit` with the strictest settings |
| `test` / `test:coverage` | Vitest: the engine's behaviour and attack suites on the memory, SQLite and PostgreSQL ([PGlite](https://pglite.dev)) stores, fast-check property tests, Postgres-equivalence and RLS tests, the identity contract on the native engine, VAPT tests and type-level tests. Coverage thresholds: 90/90/85/90. |
| `test:integration` | Starts `postgres:18.7-alpine` with `docker run --rm` (removed afterwards, no Docker files written). Runs the identity store's races on a real server, the app provider with persistent identity, the store contract and a sign-in on real MySQL 8.4 and MariaDB 11.4 (their own throwaway containers), pooling/leak/bypass tests, and the deprecated Better Auth adapter's contract and tripwires. |
| `build` | tsdown → one `dist/<entry>.mjs` + `.d.mts` per entry point |

Shared configs (`tsconfig.base.json`, `biome.base.json`, `vitest.shared.ts`, CI workflows) are synced from [strutvane-tooling](https://github.com/vishwajit-vm/strutvane-tooling). Don't edit them here.

## Works alone, better together

| Package | Role |
|---------|------|
| [`@strutvane/framework`](https://github.com/vishwajit-vm/strutvane-framework) | Backend & database core, kernel, contracts, CLI and devkit |
| [`@strutvane/auth`](https://github.com/vishwajit-vm/strutvane-auth) | Authentication, authorization, tenancy, audit (this repo) |
| [`@strutvane/ui`](https://github.com/vishwajit-vm/strutvane-ui) | Metadata-driven frontend |
| [`@strutvane/log-viewer`](https://github.com/vishwajit-vm/strutvane-log-viewer) | The log viewer UI (logging itself is built into the framework) |
| [`create-strutvane`](https://github.com/vishwajit-vm/create-strutvane) | Project starter |

## Documentation

- **Strutvane docs:** [strutvane-docs.vercel.app](https://strutvane-docs.vercel.app/)
- **Package specification:** [07-package-auth.md](https://github.com/vishwajit-vm/strutvane/blob/main/docs/07-package-auth.md)
- **Decisions:** [ADR-0007](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0007-tenancy-rls-enforcement-rules.md) (tenancy), [ADR-0008](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0008-policy-predicates-two-valued-semantics.md) (policy semantics), [ADR-0023](https://github.com/vishwajit-vm/strutvane/blob/main/docs/adr/0023-native-identity-engine-default.md) (native identity engine)
- **Ecosystem blueprint:** [strutvane/docs](https://github.com/vishwajit-vm/strutvane/tree/main/docs), starting with the [executive summary](https://github.com/vishwajit-vm/strutvane/blob/main/docs/00-executive-summary.md)

## Contributing

Issues, ideas and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Public API changes need an RFC, tests, docs and a changeset.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 The Strutvane Authors
