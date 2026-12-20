import { type Migration, migration } from '@strutvane/framework/schema'

// @strutvane/auth 0.5.3: the one team a personal access token may act in.
//
// A token reaches a team's data only when it was created bound to that team
// (`node strut auth:token:create <email> --team <slug>`), and then only that team. NULL, what every
// token made before this migration has, means no team at all, so existing tokens keep exactly the
// access they had. Membership is still checked on every request: a token stops reaching the team
// the moment its user leaves it.
//
// Optional for an upgrade: until this runs, tokens work as before and only binding a token to a
// team is refused (with this migration named as the fix).
export default migration({
  up(schema) {
    schema.table('personal_access_tokens', (t) => {
      t.string('team_id', 36).nullable().index()
      // The team_members.seq of the membership the token was bound through: a member removed and
      // added back has a new row, so a token bound before the removal stays refused.
      t.bigInteger('team_member_seq').nullable()
    })
  },
  down(schema) {
    schema.table('personal_access_tokens', (t) => {
      t.dropColumn('team_member_seq')
      t.dropColumn('team_id')
    })
  },
}) as Migration
