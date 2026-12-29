---
"@strutvane/auth": patch
---

Docs (#51, acceptance A-09): how team roles read shared `{ global: true }` tables (categories, tags) in a teams app with `generatedResources: 'role-map'`. Team-role wildcards deliberately never reach platform-wide data, so grant `category.viewAny` / `category.view` by exact name to the team roles that need them (reading only, inside the team only), or write a policy with `node strut make:policy Category`. A regression test pins that exact read grants open a shared table's list and records and nothing more: no writes, no other shared table, nothing outside the team.
