---
'@strutvane/auth': patch
---

`node strut auth:user:create` makes an account that can sign in (0.3 acceptance G-12, F-26): `--role <role>` (repeatable, from `config/auth.ts`, an unknown role is refused before anything is written), `--verified` (the email counts as confirmed), `--name` now optional (defaults to the part before the @), the password asked twice in a terminal when `--password-env` is not given, and every usage line says `node strut` (never `sv`). The admin API gains `IdentityAdmin.createUser()` for the same.

Common passwords are refused by default (decision #142): `passwords.rejectCommon` in `config/auth.ts` (default `true`; `false` turns the check off) runs the built-in `commonPasswordCheck` wherever a password is set, unless the app passes its own `passwordCheck`. `install:auth` writes the switch into a new `config/auth.ts`. `TEST_PASSWORD` in `@strutvane/auth/testing` is no longer a common passphrase.

Patch, not minor, although `passwords.rejectCommon` and `IdentityAdmin.createUser()` are additions: both are optional and additive, and every generated app depends on `^0.3.0`, which does not accept 0.4.0, so a minor would never reach the apps this fixes.
