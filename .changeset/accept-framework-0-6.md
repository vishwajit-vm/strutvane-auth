---
"@strutvane/auth": patch
---

Accepts `@strutvane/framework` 0.6 as well as 0.5 (peer and `strutvane.compat` `^0.5.6 || ^0.6.0`). Framework 0.6.0 is npm's `latest`, and auth 0.5.8's `^0.5.6` refused it, so installing both failed with ERESOLVE. The tests now run against framework 0.6.0 (and mysql2 3.27.0, the framework's peer floor). The lockstep 0.6.0 core-train release follows separately.

On framework 0.6, auth's own MySQL/MariaDB connection now reads `DB_SERVER_PUBLIC_KEY` and `DB_ALLOW_PUBLIC_KEY_RETRIEVAL` from the app's environment, like the framework does (RFC-0007 amendment 1): an app that signs in to MySQL 8 without TLS with a pinned server key, or with key retrieval allowed, no longer boots with auth's connection refused. TLS (`DB_SSLMODE`) remains the recommended setup and is passed through unchanged. On framework 0.5 both keys are ignored, as before.
