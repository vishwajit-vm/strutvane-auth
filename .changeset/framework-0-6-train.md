---
"@strutvane/auth": minor
---

Works with `@strutvane/framework` 0.6 (the 0.6 core train).

- The peer dependency and `strutvane.compat` are now `^0.6.0`. The framework CLI refuses an add-on whose compat range doesn't accept its 0.x line (exit 7, `incompatible_package`), so auth 0.5 can't be used with framework 0.6, and auth 0.6 can't be used with framework 0.5.
- No API changes in auth.

**Upgrading:** move `@strutvane/framework`, `@strutvane/auth` and `@strutvane/ui` (and your design) to `^0.6.0` together, run `npm install`, then `node strut migrate`. Read the framework's 0.5 → 0.6 upgrade guide first: production now needs an https `APP_URL`.
