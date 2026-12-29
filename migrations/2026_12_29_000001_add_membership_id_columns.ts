import { type Migration, migration } from '@strutvane/framework/schema'

// @strutvane/auth (auth#32): bind team tokens to a per-membership id instead of the row key.
//
// `team_members.membership_id` is a random id (a version 4 UUID made by auth, never by the
// database) given to each membership row when it is inserted. A role change keeps it; removing
// the member deletes it, and adding the member back gives the new row a new id. The unique index
// makes a repeated id impossible: an insert that would repeat one fails.
//
// `personal_access_tokens.team_membership_id` is the id of the membership a team-bound token was
// bound through. The token acts in its team only while the member's current row has that id.
//
// Existing rows: memberships get their id the first time a token is bound through them (auth
// fills a NULL id then, atomically), so nothing is backfilled here. Tokens bound before this
// migration have no membership id and are refused in their team: create them again with
// `node strut auth:token:create <email> --name <name> --team <slug>` and revoke the old ones.
//
// Until this runs, teams work as before; tokens bound to a team are refused, and binding a new
// one asks for this migration.
export default migration({
  up(schema) {
    schema.table('team_members', (t) => {
      t.string('membership_id', 36).nullable().unique()
    })
    schema.table('personal_access_tokens', (t) => {
      t.string('team_membership_id', 36).nullable()
    })
  },
  down(schema) {
    schema.table('personal_access_tokens', (t) => {
      t.dropColumn('team_membership_id')
    })
    schema.table('team_members', (t) => {
      t.dropColumn('membership_id')
    })
  },
}) as Migration
