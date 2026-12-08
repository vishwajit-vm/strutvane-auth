---
"@strutvane/auth": patch
---

Faster commands and server start: `@simplewebauthn/server` (passkeys) is now loaded on the first passkey request instead of when the app boots. It cost 0.2–0.5 s (measured on Windows) on every `node strut` command, also in apps that don't use passkeys (strutvane-framework#35). Passkeys work the same.
