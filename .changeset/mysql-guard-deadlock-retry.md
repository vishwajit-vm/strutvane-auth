---
'@strutvane/auth': patch
---

MySQL and MariaDB: a passkey removal or a team role change that the database picks as a deadlock victim is now retried instead of answering 500 (#38).

- **What changed.** The two checks that must not be skipped, "the team keeps an owner" (`changeMemberRole`, removing a member) and "the user keeps a way to sign in" (`deletePasskeyKeepingSignIn`), already decided from rows they lock. When two writers lock the same rows in opposite orders, InnoDB rolls one of them back with `ER_LOCK_DEADLOCK` (1213). The check then failed with a server error. Now the whole transaction runs again, as on PostgreSQL since 0.5.5: at most four attempts with a short random pause, every row locked and read again, so the retry decides from what the other writer committed. After the fourth attempt the error is thrown (fail closed: nothing was changed).
- **Not retried: a lock wait timeout** (`ER_LOCK_WAIT_TIMEOUT`, 1205). By default InnoDB rolls back only the waiting statement then, not the transaction, and the other writer has held the lock for `innodb_lock_wait_timeout` (50 s by default), so a retry would most likely wait that long again. It fails at once, as before, and changes nothing.
- **Call these checks outside your own transaction.** A deadlock rolls back the whole outer transaction, so inside one a retry cannot help: the check runs once and the error goes up, and your app retries its transaction. The store port's TSDoc says so.
- Tested on real MySQL 8.4 and MariaDB 11.4 by forcing the deadlock: the check is retried on a one-connection pool, succeeds or refuses from the new rows, and never leaves a team without an owner or a user without a passkey.
