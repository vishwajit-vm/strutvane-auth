---
"@strutvane/auth": patch
---

Docs: what a team role's `*` covers for add-on permissions, and how to grant the rest (#29). No behaviour change.

- **Decision.** Inside a team, `*` stays bounded to resources auth knows are team data (a `tenantId` column): anyone who signs up can create a team and hold its `owner` role, so a team role's wildcard must never reach data that spans every team. `dashboards.<name>` is a permission name, not team data, so `*` does not cover it; grant `'dashboards.*'` (every dashboard) or `'dashboards.<name>'`. `<model>.viewAny` is covered for a model with a tenant column (a policy schema, or `generatedResources: 'role-map'` and the framework's resource catalog), and not for a platform-wide model or a name that is no model's resource name (such as a table name).
- **README** "Roles": a table of each add-on permission, whether `*` covers it, and the grant to add.
- **Tests** (`test/addon-permissions.test.ts`): every case of the issue, the documented grants, and property tests that `'<resource>.*'` and `'<resource>.<action>'` match exactly their own segments (never a prefix, suffix, case variant or other resource), that a tenant wildcard never reaches an unknown or platform-wide resource, and that any permission string other than exactly `<resource>.<action>` is refused.
