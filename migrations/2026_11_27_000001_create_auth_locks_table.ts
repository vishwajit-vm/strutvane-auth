import { type Migration, migration } from '@strutvane/framework/schema'

// @strutvane/auth: one row per named guard (`first-admin`), locked with `SELECT … FOR UPDATE`
// to run a check-then-insert one at a time on MySQL and MariaDB.
//
// Why a row, not a lock on the rows being checked: "is there an admin yet?" looks at rows that do
// not exist. InnoDB guards a missing row only with a gap lock, which two transactions can hold at
// once (and READ COMMITTED takes none), so two first-admin runs could both see "none" and both
// insert. A lock on one EXISTING row always queues the second run behind the first, at every
// isolation level. The row is inserted at runtime (`INSERT IGNORE`), because migrations hold
// schema only. PostgreSQL (a table lock) and SQLite (the database write lock) do not need it.
export default migration({
  up(schema) {
    schema.create(
      'auth_locks',
      (t) => {
        t.id('seq')
        t.string('name', 64).unique()
      },
      { internal: true },
    )
  },
  down(schema) {
    schema.dropIfExists('auth_locks')
  },
}) as Migration
