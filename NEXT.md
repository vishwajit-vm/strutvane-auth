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
- Review of PR #33 (2026-12-20), fixed on this branch:
  - M-1 (d8f72ee): the catalog is wired only with `generatedResources: 'role-map'`
    (`generatedResourcesOptIn`, `src/resource-catalog.ts`); unset/`admin-only`/anything else never
    reads it, so `permissions.can()` from hand-written code opens nothing new either.
  - L-1 (be7ad61): undescribed/refused types are never cached, a type the catalog stops
    describing is dropped, both per-type maps capped at 1024 (`src/policy/bounded.ts`).
  - L-2: internal tables and types (`src/policy/internal-resources.ts`): the framework's internal
    list + auth's tables + `team_`/`auth_`/`strutvane_` prefixes + the Better Auth tables (by table
    name only), and the matching resource types (+ `apiToken`, `membership`, `team*`/`auth*`/
    `strutvane*` prefixes).
  - L-3 (framework side): README/config TSDoc say the owner column is inferred and to check
    `node strut permissions` before opting in.
- `AuthConfig.generatedResources?: 'admin-only' | 'role-map'`: the framework reads it; auth wires the
  catalog only when it is exactly `'role-map'` (`generatedResourcesOptIn`, review M-1).
- Tests: `test/resource-catalog.test.ts` (attack cases: tenant wildcard vs global table, own with
  missing/null/other-type owner, 64-bit ids, hostile rebound catalog, precedence, no catalog,
  re-registration; real token wiring runs only when the installed framework exports the token),
  `test/types.test-d.ts`. README section, changeset (patch) → 0.5.4.

## Not done / must follow

- **Peer range (done 2026-12-20, after framework 0.5.6 reached npm `latest`, gitHead 74168d4):**
  peer and `strutvane.compat` `^0.5.6`, dev dependency `0.5.6` from the registry (lockfile
  resolved from registry.npmjs.org); `ResourceCatalogToken` and the contract types are imported
  directly (namespace lookup and mirrored types removed); the real-token tests run unskipped.
- No int8 in auth: owner ids past 2^31-1 never match `own` grants (narrows). Open question.
- Not checkable by auth: that a described column really exists in the table (trusted app code
  binds the token; see the module docs of `catalog.ts`).

## How to verify

`npm ci && npm run ci` and `npm run test:integration` (Docker). Every test in
`test/resource-catalog.test.ts` runs (none skipped).

## Results (2026-12-20, agent-reported)

- Gate (`npm run ci`, slot runner) with framework 0.5.6 tarball (`fw-teams` d2c10e4) installed
  `--no-save`: 73 files, 1,280 tests passed, coverage 94.97 / 90.68 / 95.68 / 96.48 (stmts /
  branches / funcs / lines), build OK. `catalog.ts` and `resource-catalog.ts` at 100%.
- Integration (`npm run test:integration`, real PostgreSQL 18, same tarball): 8 files, 125 passed.
- Against the committed dev dependency (framework 0.5.0, `npm ci`): `tsc --noEmit` clean; the
  five touched test files 125 passed, 1 skipped (the real-token test, as designed).
- First gate run failed one drift test (`app-database.test.ts`: framework ≥0.5.1 reads
  `DB_CLIENT_CHECK_INTERVAL_MS`, `DB_RELEASE_CEILING_MS`); fixed in 430d6b9 (pre-existing gap,
  surfaced only by a newer framework).

## Results after the review fixes (2026-12-20, agent-reported)

- Gate (slot runner, framework 0.5.6 tarball `--no-save`): 73 files, 1,289 tests passed, coverage
  94.98 / 90.69 / 95.70 / 96.50, build OK.
- Integration (slot runner, same tarball): 8 files, 125 passed.
- With the committed framework 0.5.0: `tsc` clean; `test/resource-catalog.test.ts` 35 passed,
  1 skipped (the `'role-map'` real-token test, as designed).

## Results on the published framework 0.5.6 (2026-12-20, agent-reported)

- `npm ci` (framework 0.5.6 from the registry), gate via the slot runner: 73 files, 1,289 tests
  passed, 0 skipped, coverage 94.98 / 90.66 / 95.69 / 96.50, build OK. A first run had one
  30 s timeout under load in `test/team-commands.test.ts` (untouched); that file passed alone
  (6/6) and the full re-run was green.
- Integration (slot runner): 8 files, 125 passed.
