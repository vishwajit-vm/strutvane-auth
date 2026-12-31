---
"@strutvane/auth": patch
---

Team roles can read shared tables (#51, acceptance A-09). In a teams app with `generatedResources: 'role-map'`, a table the framework's resource catalog marks `global: true` (created with `{ global: true }`: every team may see all of it) is now reached by a team role's `'*'`, `'*.viewAny'` and `'*.view'` for reading only (`viewAny`, `view`). Writes stay with platform roles and exact grants; a table without a tenant column that is not marked stays platform-wide; `scope: 'any'` roles still reach only tenant data; `wildcardExclude` still keeps a table out. Only an own `global: true` on a description without a tenant column counts (fail closed). Until the framework puts the mark in the catalog, grant `category.viewAny` / `category.view` by exact name or write a policy with `node strut make:policy Category`; README "Shared tables in a teams app" shows both.
