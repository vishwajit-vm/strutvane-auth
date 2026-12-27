---
'@strutvane/auth': patch
---

Auth kits (RFC-0030): pick `api`, `headless`, `basic` or `full` (default) and switch later.

- `@strutvane/auth/kits`: the kit → switch table as data (`AUTH_KITS`, `kitFeatures`, `planKitSwitch`, `kitsMatching`), for the installer and tools.
- `node strut auth:kit [kit]`: shows the current kit, or switches. Upgrades write the switches and copy missing migrations. Downgrades fail closed: they count what is affected first, refuse when teams exist or an account would lose its only way in, revoke API tokens when they turn off, keep two-factor secrets and passkeys, and need `--confirm` (or a typed confirmation). `--pretend` and `--reset-custom`. Idempotent.
- `install:auth --kit <kit>` writes a new `config/auth.ts` for that kit.
- `GET {api}/auth/features`: public booleans for `@strutvane/ui` (plus a recovery hint in local development).
- New switches: `features.browserSessions` (the sessions routes, on by default) and `features.screens` (read by ui).
- `features.passkeys` without a `passkeys` block no longer fails the boot: the relying party comes from `APP_URL`.
