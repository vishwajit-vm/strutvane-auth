# fix/role-wildcards-addons-29: what a team role's `*` covers for add-on permissions (2026-12-29)

Closes auth#29 ("Team role wildcards don't cover add-on permissions").

## Done

- **Decision (to confirm, see the PR):** keep the in-tenant wildcard bound as it is (module docs of
  `src/policy/roles.ts`, normative). `dashboards.<name>` is a permission name, not team data, so a
  team role's `*` does not cover it; `'dashboards.*'` (exact resource, action wildcard) does, and
  is not subject to the tenant bound. `<model>.viewAny` is covered when auth knows the model has a
  tenant column (policy schema, `schemas`, or `generatedResources: 'role-map'` + catalog).
- No code change in `src/`. README "Roles" gained the add-on table and example; changeset (patch).
- Tests: `test/addon-permissions.test.ts` (15 tests: issue cases, documented grants, fast-check
  segment-boundary properties).

## Follow-ups (other repos)

- charts checks `<table>.viewAny` (`invoices.viewAny`), while the framework and its catalog name
  resources by model (`invoice`): those permissions never match a policy or the catalog. Needs a
  charts issue/decision.
- dashboards/charts install messages could suggest `'dashboards.*'` and drop "whether it should is
  open" once this is merged.
- strutvane-docs: mirror the README table on the auth roles page.

## How to verify

`npm ci && npm run ci` (3x). `npx vitest run test/addon-permissions.test.ts` for this change alone.
