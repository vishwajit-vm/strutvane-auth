---
"@strutvane/auth": patch
---

MySQL and MariaDB: every other store transaction that the database picks as a deadlock victim is now retried too, instead of answering 500 (#40).

- **What changed.** 0.5.6 retried the two guards (#38). Now the store's remaining transactions run the same way: taking a single-use secret (`consumeOneTime`, `consumeInvitation`), replacing a user's roles or recovery codes (`setUserRoles`, `replaceRecoveryCodes`), creating a team (`createTeam`), renaming a team role (`renameTeamRole`) and the shared rate-limit counter (`increment`). Raising a user's credentials epoch (`bumpCredentialsEpoch`, 0.5.7) runs in the same helper too, although on its own it holds one row lock and is not picked as a victim. When InnoDB rolls one back with `ER_LOCK_DEADLOCK` (1213), the whole transaction runs again: at most four attempts with a short random pause, then the error is thrown (fail closed: nothing changed).
- **Why a retry is safe.** Each of these writes only its own rows and sends nothing (no event, mail or log) before it commits, and decides only from its arguments and the rows it reads inside the attempt. The deadlock rolls back everything the attempt did, so a retry never applies a write twice: a secret is still handed out at most once, a counter still counts each call once, a role or code replacement still leaves exactly the new set, and a team whose id or owner row the other writer took answers `false` as before.
- **Same limits as the guards.** A lock wait timeout (1205) is not retried, and inside your own app transaction nothing is retried (the deadlock has already rolled back the whole outer transaction): call these outside one, or retry your whole transaction.
- `createFirstAdmin` is not retried: it runs once from a seeder, and a deadlock there changes nothing; run `db:seed` again.
- Tested on real MySQL 8.4 and MariaDB 11.4 by forcing a deadlock for each transaction, with the other writer rolling back and committing.
