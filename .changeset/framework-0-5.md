---
"@strutvane/auth": minor
---

Works with `@strutvane/framework` 0.5 (the 0.5 core train).

- The peer dependency and `strutvane.compat` are now `^0.5.0`. The framework CLI refuses an add-on whose compat range doesn't accept its 0.x line (exit 7, `incompatible_package`), so auth 0.4 can't be used with framework 0.5, and auth 0.5 can't be used with framework 0.4.
- No API changes in auth.
- **A front end on another origin now needs both lists.** Framework 0.5 also checks the `Origin` header of every write that carries the session cookie, before auth sees the request. `auth.trustedOrigins` still decides sign-in and the other calls made before a session exists, but a signed-in write (sign-out, team members, your API) from an origin the framework doesn't trust now gets 419 `csrf_token_mismatch`. List that origin in `bootstrap/app.ts` too: `.withMiddleware((m) => m.validateCsrfTokens({ origins: ['https://spa.example.com'] }))`. Apps whose UI is served from `APP_URL` (the default) need no change.

**Upgrading:** move `@strutvane/framework`, `@strutvane/auth` and `@strutvane/ui` (and your design) to `^0.5.0` together, run `npm install`, then `node strut migrate`.
