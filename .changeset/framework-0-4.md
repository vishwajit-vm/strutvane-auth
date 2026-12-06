---
"@strutvane/auth": minor
---

For `@strutvane/framework` 0.4 (the 0.4 core train).

- The peer dependency and `strutvane.compat` are now `^0.4.0`. The 0.4 CLI refuses an add-on whose compat range doesn't accept 0.4 (exit 7, `incompatible_package`), so auth 0.3 can't be used with framework 0.4, and auth 0.4 can't be used with framework 0.3.
- No API changes in auth. Its tables (team members included) are `internal`, so framework 0.4's new rules for pivot tables and includes don't touch them.

**Upgrading:** move `@strutvane/framework`, `@strutvane/auth` and `@strutvane/ui` (and your design) to `^0.4.0` together, run `npm install`, then `node strut migrate` (framework 0.4 needs it to write the relation allow-list into `.strutvane/resources.json`).
