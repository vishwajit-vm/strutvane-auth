---
"@strutvane/auth": patch
---

Tenant wildcards and `{ own: true }` grants now reach generated resources in teams apps (acceptance B-02, auth half; RFC-0027).

- **The role map reads the framework's resource catalog.** A resource with no policy file used to have no known schema, so inside a team the `owner`'s `'*'` and a member's `'*.view'` never reached it, and `{ own: true }` never matched. On framework 0.5.6+, with `generatedResources: 'role-map'` in `config/auth.ts`, the provider reads each such resource's tenant and owner columns from the framework's `ResourceCatalogToken`, lazily, so they apply. A policy's schema and an explicit `schemas` entry still win. New `createPermissionProvider` option `catalog`.
- **Fail closed.** The catalog's answer is checked, not trusted:
  - a description of another resource, or of `users` or an auth table, is ignored;
  - a tenant column must be a listed text or uuid column, else the resource counts as platform-wide, so tenant wildcards never reach it;
  - an owner column must be a listed text, uuid or integer column;
  - integer ids past 2^31-1, row values of the wrong type and non-UUID actor ids on a uuid owner column never match. They are refused, not answered with a server error.
- **Older frameworks are unchanged.** On a framework without the token, resources without a policy behave exactly as before. The token is looked up at runtime, so auth still loads on framework 0.5.0–0.5.5.
- `defineAuthConfig` accepts `generatedResources: 'admin-only' | 'role-map'`. The framework reads it; auth only types it.
- Auth's own database connection now also passes `DB_CLIENT_CHECK_INTERVAL_MS` and `DB_RELEASE_CEILING_MS` from the app's `.env`. The framework has read both since 0.5.1; before, auth dropped them when they were set only in `.env`.
