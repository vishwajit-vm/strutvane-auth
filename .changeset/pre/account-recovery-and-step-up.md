---
"@strutvane/auth": minor
---

Account recovery, step-up and boot checks.

- **Adding a tenant member** sends an invitation (202, the same answer for every address); the invitee joins by accepting it.
- **Password reset** and the first mailbox proof of a never-verified account now remove every other way into the account: sessions, personal access tokens, passkeys, the authenticator app (TOTP) and its recovery codes. The owner is mailed the list of what was removed (`password-changed` gains `via` and `removed`; new mail kind `credentials-removed`). Audit events `passkey.removed`, `two-factor.disabled` and `token.revoked` are emitted for each.
- **Changing the password in settings** also revokes personal access tokens. Passkeys and TOTP are kept by default; the new option `passwords.keepSecondFactorsOnChange: false` removes them too. An account setting its first password always keeps its passkeys.
- **Leaving an impersonation** (`DELETE /impersonate`) signs out (204) instead of starting a new admin session.
- **Creating a personal access token** and **finishing a passkey registration** need a recent password confirmation, like the other sensitive settings.
- **Email verification links:** opening the link (GET) shows a page with a confirm button; the POST verifies.
- **Boot check:** a plain-http `appUrl` outside local development hosts is refused whenever a feature that sets cookies is on (not only email links).
- **First admin on MySQL/MariaDB:** concurrent runs queue on a guard row in the new `auth_locks` table. Run `node strut auth:migration` then `node strut migrate` to add the new migration.
- **Deleting a user** removes their sessions, tokens, passkeys, recovery codes, links, memberships and roles in the same transaction (framework delete hook). `deleteUserAuthRows(db, id)` is exported for code that deletes users directly; `auth.system.forgetUser(id)` does the same on the engine's store.
- **Reset, email-link and sign-up requests** do the same work for every address before answering; the lookup, writes and mail run after the response.
