---
'@strutvane/auth': patch
---

New command `node strut auth:user:password <email>` (or `--email`): set the password of an existing account, for example the first admin whose one-time password was never shown (found in the 2026-12-01 demo, where the app pointed at a command that did not exist and nobody could sign in).

- The password comes from `--password-env <VAR>` when given; otherwise, in a terminal, from a hidden prompt asked twice (both must match); otherwise the command stops and says to use `--password-env`. It is never a flag and never printed or returned.
- The same password rules as sign-up and `auth:user:create`; a refused password changes nothing and the message says why.
- Every session of the account (remembered sign-ins too), personal access token, outstanding reset and email link and remembered device is revoked, and a password lockout lifted. Passkeys and TOTP stay. `password.changed` (domain event `auth.password.changed`) and the `password-changed` mail carry the new `via: 'system'`.
- Exit codes: 2 usage, 3 refused (unknown email, refused password, the two entries differ, accounts kept in memory), 5 database unreachable, 130 cancelled.
- API: `auth.system.setPassword({ userId, password })` (new `SetPasswordOutcome` type), `IdentityAdmin.setPassword({ email, password })` from `@strutvane/auth/admin`, `IdentityAdminError.issues`, and `createUserPasswordCommand()` from `@strutvane/auth/commands`.
