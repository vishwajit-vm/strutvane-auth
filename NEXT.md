# feat/resource-catalog: @strutvane/auth 0.5.4 (2026-12-20)

The auth half of acceptance B-02 (2026-12-15 teams run): tenant wildcards and `{ own: true }`
role-map grants reach generated CRUD resources without a policy, through the framework's new
`ResourceCatalog` contract / `ResourceCatalogToken` (framework 0.5.6, framework#57; hub RFC-0027
draft on `rfc/framework-056-surface`, open question 1, option (a)).

## Done

- `src/policy/catalog.ts`: description → `ModelSchema` (columns by name + `tenantId` / `ownerId`
  aliases), checked and never throwing: wrong type, unsafe or identity table (`users`, auth
  tables), duplicate column → no schema; tenant column must be a listed text/uuid column, owner
  column a listed text/uuid/integer column; `integer` → `int4`. `recordForSchema` reads a row as the
  described types (out-of-range / wrongly typed → `null`). `catalogSchemas` caches per description
  (by identity, then by content) and re-reads the catalog on every check.
- `src/policy/provider.ts`: option `catalog`; precedence policy schema > `schemas` > catalog;
  catalog records go through `recordForSchema`; a non-UUID actor id on a uuid owner column is a
  refusal (`default-deny:actor-id-type`) / `FALSE` list, not a 500. `filterableFields` unchanged.
- `src/resource-catalog.ts` + `src/provider.ts`: the app provider reads `ResourceCatalogToken` from
  the `@strutvane/framework/core` namespace at runtime, so auth still loads on framework 0.5.0–0.5.5
  (no token → exactly today's behaviour).
- `AuthConfig.generatedResources?: 'admin-only' | 'role-map'` (typed only; the framework reads it).
- Tests: `test/resource-catalog.test.ts` (attack cases: tenant wildcard vs global table, own with
  missing/null/other-type owner, 64-bit ids, hostile rebound catalog, precedence, no catalog,
  re-registration; real token wiring runs only when the installed framework exports the token),
  `test/types.test-d.ts`. README section, changeset (patch) → 0.5.4.

## Not done / must follow

- **Peer range:** `@strutvane/framework` peer, dev dependency and `strutvane.compat` stay `^0.5.0` /
  `0.5.0`, because 0.5.6 is not on npm yet. Once it is published: move the peer and `compat` to
  `^0.5.6`, the dev dependency to `0.5.6`, import `ResourceCatalogToken` and the contract types
  directly (drop the namespace lookup and the mirrored types in `catalog.ts`), and drop the
  `skipIf` in `test/resource-catalog.test.ts`.
- CI (dev dependency 0.5.0) skips the one real-token test; it ran locally against a 0.5.6 tarball
  packed from `fw-teams` d2c10e4.
- No int8 in auth: owner ids past 2^31-1 never match `own` grants (narrows). Open question.
- Not checkable by auth: that a described column really exists in the table (trusted app code
  binds the token; see the module docs of `catalog.ts`).

## How to verify

`npm ci && npm run ci`; to exercise the real token, `npm pack` framework 0.5.6 and
`npm install --no-save <tgz>` first, then `npx vitest run test/resource-catalog.test.ts`
(the "uses the catalog bound under the framework token" test must run, not skip).
