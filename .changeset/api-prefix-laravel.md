---
'@strutvane/auth': patch
---

Auth follows the app's API prefix and no longer adds `/v1` on its own: with no `version` in `config/api.ts` the endpoints are under `/api/auth/*`, like Laravel and the framework's routing default (`withRouting` `apiPrefix ?? '/api'`). An app that versions its API keeps `/api/v1/auth/*` by saying so (`prefix: '/api/v1'` or `version: 'v1'`). Before, `config/api.ts` `{ prefix: '/api' }` (or no file at all) put auth at `/api/v1/auth` while the app's API was at `/api`, so the UI's sign-in got 404s.
