---
"@strutvane/auth": patch
---

The origin check on the state-changing auth endpoints now answers 403 `origin_not_trusted` (title "This address is not trusted for this request") with a `detail` that names the app's `APP_URL` origin and the two fixes, instead of a bare `forbidden` (framework#127, acceptance A-05: signing in from `http://127.0.0.1:3000` for an app whose `APP_URL` is `http://localhost:3000` gave no cause). The request's own `Origin` is never echoed. Exactly the same origins pass as before. A client that matched `code === 'forbidden'` for this refusal should match `origin_not_trusted`; the status is still 403. The detail is auth's English fallback: an `errors.origin_not_trusted.detail` key in the app's catalog replaces it.
