---
'@strutvane/auth': patch
---

The email-verification confirm page (`GET {api}/auth/email/verify/:id/:hash`) now posts back under the auth API prefix. The app provider serves the engine with its base stripped, so the page's form action was `/email/verify/...`, outside the auth API, and verification failed (found by a VAPT run on a fresh app, 2026-12-02). `createAuthHandler` takes a new `mountPath` option (default `''`), which the provider sets to `{api}/auth`.
