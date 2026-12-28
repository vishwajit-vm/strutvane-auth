import { type Migration, migration } from '@strutvane/framework/schema'

// @strutvane/auth 0.5.7: the credentials epoch.
//
// `users.credentials_epoch` goes up by one every time an account's credentials are revoked (a
// password change or reset, a second-factor reset, `auth:recover --sign-out`). Every session and
// personal access token records the epoch it was issued under and works only while the two
// match, so a session or token issued by a request that was already running when the credentials
// were revoked stops working at once instead of outliving the revocation.
//
// Every existing row gets 0, so nothing changes for them. Optional for an upgrade: until this
// runs, revocation works as before (rows are deleted) without the epoch check.
export default migration({
  up(schema) {
    schema.table('users', (t) => {
      t.bigInteger('credentials_epoch').default(0)
    })
    schema.table('auth_sessions', (t) => {
      t.bigInteger('credentials_epoch').default(0)
    })
    schema.table('personal_access_tokens', (t) => {
      t.bigInteger('credentials_epoch').default(0)
    })
  },
  down(schema) {
    schema.table('personal_access_tokens', (t) => {
      t.dropColumn('credentials_epoch')
    })
    schema.table('auth_sessions', (t) => {
      t.dropColumn('credentials_epoch')
    })
    schema.table('users', (t) => {
      t.dropColumn('credentials_epoch')
    })
  },
}) as Migration
