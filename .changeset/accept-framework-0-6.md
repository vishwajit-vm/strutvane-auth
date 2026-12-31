---
"@strutvane/auth": patch
---

Accepts `@strutvane/framework` 0.6 as well as 0.5 (peer and `strutvane.compat` `^0.5.6 || ^0.6.0`). Framework 0.6.0 is npm's `latest`, and auth 0.5.8's `^0.5.6` refused it, so installing both failed with ERESOLVE. The tests now run against framework 0.6.0 (and mysql2 3.27.0, the framework's peer floor). The lockstep 0.6.0 core-train release follows separately.
