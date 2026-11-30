---
"@strutvane/auth": minor
---

Apps rendered from the skeleton boot with sign-in on (issue #5), and auth installs itself.

- **Both policy styles in `app/policies`.** A framework policy (a class or object with `viewAny`, `view`, `create`, `update`, `delete`, `before`: what the skeleton's `user.policy.ts` and `make:migration` write) is left to the framework's gate; `definePolicy(...)` files are still compiled by auth. The boot no longer fails with "must default-export definePolicy(...)". A file that exports neither fails the boot with `invalid_policy_file` (a `BootError` that names the fix). `loadPolicies(root, { onFrameworkPolicy })` (still exported from `@strutvane/auth/provider`) returns only the `definePolicy` ones.
- **`node strut install:auth`:** registers `@strutvane/auth/provider` in `bootstrap/providers.ts` (through the framework's app patcher, 0.2.0-next.2+; with an older framework it prints the two lines to add), copies the migrations and writes `config/auth.ts` when the app has none. Every step is idempotent; a provider that must be added by hand exits 3.
- **Integer keys.** `actor.id` compares with `int4` columns (the integer primary keys every generated table has): it binds as the integer it spells, and an id that is not a canonical in-range integer (`'042'`, `'4.2'`, a uuid) never matches, in memory and in SQL. New exports `ACTOR_ID_TYPES` and `actorIdFor`. `{ action, own: true }` role grants work on an `int4` `ownerId`. `actor.tenantId` and `actor.attrs.*` keep their exact types.
- **API base:** a `config/api.ts` prefix that already ends in a version (`/api/v1`) is used as it is (never `/api/v1/v1`); `version: ''` means none.
- **In-process test requests** (`APP_ENV=testing`, no socket) count as loopback for the per-IP limits, without the missing-client-address warning. Every other environment still warns.
