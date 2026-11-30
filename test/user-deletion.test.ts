/**
 * Deleting a user removes everything auth keeps for them (sessions, personal access tokens,
 * passkeys, recovery codes, one-time links, team memberships, global roles), so no row of a
 * deleted account outlives it. Auth's `user_id` columns are text, so there is no `ON DELETE
 * CASCADE`; the framework's delete hook does it instead, in the delete's own transaction on SQL
 * stores. The table test covers every auth table × every store, and checks another user's rows are
 * never touched.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { PGlite } from '@electric-sql/pglite'
import { createHooks } from '@strutvane/framework/core'
import { Connection, pgliteDriver, sql, sqliteDriver } from '@strutvane/framework/database'
import { afterAll, describe, expect, it } from 'vitest'
import { deleteUserAuthRows, registerUserDeletion } from '../src/user-deletion.ts'
import { harness, PASSWORD, STORES } from './engine/helpers/harness.ts'
import { authSchema, sqliteWithAuthSchema } from './support/auth-schema.ts'

const dir = mkdtempSync(join(tmpdir(), 'sv-auth-user-deletion-'))
const cleanups: (() => Promise<void>)[] = []
afterAll(async () => {
  for (const c of cleanups.splice(0).reverse()) await c()
  rmSync(dir, { recursive: true, force: true })
})

const TABLES = [
  'auth_sessions',
  'personal_access_tokens',
  'passkeys',
  'two_factor_recovery_codes',
  'auth_one_time_tokens',
  'team_members',
  'user_roles',
] as const

interface Db {
  readonly connection: Connection
  count(table: string, userId: number): Promise<number>
}

let files = 0
async function sqlite(): Promise<Db> {
  const file = join(dir, `app-${++files}.sqlite`)
  sqliteWithAuthSchema(file).close()
  const connection = new Connection(sqliteDriver(file))
  const raw = new DatabaseSync(file)
  cleanups.push(async () => {
    raw.close()
    await connection.close()
  })
  return {
    connection,
    count: async (table, userId) =>
      Number(
        (
          raw
            .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE user_id = ?`)
            .get(table === 'user_roles' ? userId : String(userId)) as { n: number }
        ).n,
      ),
  }
}

async function postgres(): Promise<Db> {
  const pg = await PGlite.create()
  for (const statement of authSchema('postgres')) await pg.query(statement)
  const connection = new Connection(pgliteDriver(pg))
  cleanups.push(async () => {
    await connection.close()
    await pg.close().catch(() => undefined)
  })
  return {
    connection,
    count: async (table, userId) =>
      Number(
        (
          await pg.query<{ n: number }>(
            `SELECT COUNT(*)::int AS n FROM ${table} WHERE user_id = $1`,
            [table === 'user_roles' ? userId : String(userId)],
          )
        ).rows[0]?.n,
      ),
  }
}

/** Two users, each with one row in every auth table. */
async function seed(db: Db): Promise<[number, number]> {
  const c = db.connection
  const ids: number[] = []
  for (const email of ['gone@acme.test', 'stays@acme.test']) {
    await c.run(
      sql`INSERT INTO ${sql.id('users')} (${sql.id('name')}, ${sql.id('email')}, ${sql.id('password')}) VALUES (${'x'}, ${email}, ${'h'})`,
    )
    const row = await c.run(
      sql`SELECT ${sql.id('id')} FROM ${sql.id('users')} WHERE ${sql.id('email')} = ${email}`,
    )
    ids.push(Number(row.rows[0]?.['id']))
  }
  for (const id of ids) {
    const u = String(id)
    const tag = `${u}${'0'.repeat(63 - u.length)}`
    await c.run(
      sql`INSERT INTO ${sql.id('auth_sessions')} (${sql.id('id')}, ${sql.id('user_id')}, ${sql.id('state')}, ${sql.id('method')}, ${sql.id('created_at')}, ${sql.id('last_activity')}, ${sql.id('expires_at')}, ${sql.id('idle_ms')}, ${sql.id('remember')}) VALUES (${tag}, ${u}, ${'active'}, ${'password'}, ${1}, ${1}, ${9}, ${9}, ${false})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('personal_access_tokens')} (${sql.id('id')}, ${sql.id('user_id')}, ${sql.id('name')}, ${sql.id('token')}, ${sql.id('abilities')}, ${sql.id('created_at')}) VALUES (${`t-${u}`}, ${u}, ${'CI'}, ${tag}, ${'[]'}, ${1})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('passkeys')} (${sql.id('id')}, ${sql.id('user_id')}, ${sql.id('name')}, ${sql.id('credential_id')}, ${sql.id('credential_key')}, ${sql.id('public_key')}, ${sql.id('counter')}, ${sql.id('transports')}, ${sql.id('backed_up')}, ${sql.id('created_at')}) VALUES (${`p-${u}`}, ${u}, ${'Key'}, ${`cred-${u}`}, ${tag}, ${'AA'}, ${0}, ${'[]'}, ${false}, ${1})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('two_factor_recovery_codes')} (${sql.id('user_id')}, ${sql.id('digest')}) VALUES (${u}, ${tag})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('auth_one_time_tokens')} (${sql.id('digest')}, ${sql.id('purpose')}, ${sql.id('user_id')}, ${sql.id('payload')}, ${sql.id('created_at')}, ${sql.id('expires_at')}) VALUES (${tag}, ${'password-reset'}, ${u}, ${'{}'}, ${1}, ${9})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('team_members')} (${sql.id('team_id')}, ${sql.id('user_id')}, ${sql.id('role')}) VALUES (${'team-1'}, ${u}, ${'member'})`,
    )
    await c.run(
      sql`INSERT INTO ${sql.id('user_roles')} (${sql.id('user_id')}, ${sql.id('role')}) VALUES (${id}, ${'admin'})`,
    )
  }
  return [ids[0] ?? 0, ids[1] ?? 0]
}

describe.each([
  ['sqlite', sqlite],
  ['postgres', postgres],
] as const)('deleteUserAuthRows (%s)', (_name, open) => {
  it('removes one row from every auth table for that user, none of anyone else', async () => {
    const db = await open()
    const [gone, stays] = await seed(db)
    expect(await deleteUserAuthRows(db.connection, gone)).toBe(TABLES.length)
    for (const table of TABLES) {
      expect(await db.count(table, gone), table).toBe(0)
      expect(await db.count(table, stays), table).toBe(1)
    }
    // Idempotent.
    expect(await deleteUserAuthRows(db.connection, gone)).toBe(0)
  })

  it('runs in the delete hook, inside the delete transaction: a failed delete keeps everything', async () => {
    const db = await open()
    const [gone, stays] = await seed(db)
    const hooks = createHooks<Record<string, unknown>>()
    const forgotten: string[] = []
    const off = registerUserDeletion(
      hooks as unknown as Parameters<typeof registerUserDeletion>[0],
      { sqlStore: true, forget: async (id) => void forgotten.push(id) },
    )
    // Another resource, or an update, touches nothing.
    await hooks.run('resource.onWrite', {
      resource: 'Post',
      type: 'post',
      action: 'delete',
      record: { id: gone },
      db: db.connection,
    })
    await hooks.run('resource.onWrite', {
      resource: 'User',
      type: 'user',
      action: 'update',
      record: { id: gone },
      db: db.connection,
    })
    for (const table of TABLES) expect(await db.count(table, gone), table).toBe(1)

    // The delete's transaction rolls back: auth's rows stay with the user.
    await expect(
      db.connection.transaction(async () => {
        await hooks.run('resource.onWrite', {
          resource: 'User',
          type: 'user',
          action: 'delete',
          record: { id: gone },
          db: db.connection,
        })
        throw new Error('the delete failed')
      }),
    ).rejects.toThrow('the delete failed')
    for (const table of TABLES) expect(await db.count(table, gone), table).toBe(1)

    await db.connection.transaction(async () => {
      await hooks.run('resource.onWrite', {
        resource: 'User',
        type: 'user',
        action: 'delete',
        record: { id: gone },
        db: db.connection,
      })
    })
    for (const table of TABLES) {
      expect(await db.count(table, gone), table).toBe(0)
      expect(await db.count(table, stays), table).toBe(1)
    }
    expect(forgotten).toEqual([])
    off()
  })
})

describe('deleteUserAuthRows input', () => {
  it('refuses anything that is not a user id (never reaches SQL)', async () => {
    const run = async () => ({ rows: [], rowsAffected: 0 })
    for (const bad of ['', "1'; DROP TABLE users; --", 'a'.repeat(65), '1 OR 1=1'])
      await expect(deleteUserAuthRows({ run } as never, bad)).rejects.toThrow(TypeError)
  })

  it('without a transaction on a SQL store the hook fails closed', async () => {
    const hooks = createHooks<Record<string, unknown>>()
    registerUserDeletion(hooks as unknown as Parameters<typeof registerUserDeletion>[0], {
      sqlStore: true,
      forget: async () => undefined,
    })
    await expect(
      hooks.run('resource.onWrite', { resource: 'User', action: 'delete', record: { id: 1 } }),
    ).rejects.toThrow()
  })
})

describe.each(STORES)('auth.system.forgetUser (%s store)', (store) => {
  it('leaves nothing of the user in the engine store; the in-memory driver runs it after the commit', async () => {
    const h = harness({ store, config: { features: { apiTokens: true, teams: true } } })
    const gone = await h.user('gone@acme.test')
    const stays = await h.user('stays@acme.test')
    for (const u of [gone, stays]) {
      const b = await h.signedIn(u.email)
      await h.auth.passwords.confirm(b.req, { password: PASSWORD })
      await h.auth.tokens.create(b.req, { name: 'CI' })
      await h.auth.teams.create(b.req, { name: `Team of ${u.email}` })
      await h.store.replaceRecoveryCodes(u.id, ['a'.repeat(64)])
      await h.store.setUserRoles(u.id, ['member'])
    }
    const staysTeams = (await h.store.listUserTeams(stays.id)).length
    expect(staysTeams).toBeGreaterThan(0)
    const hooks = createHooks<Record<string, unknown>>()
    registerUserDeletion(hooks as unknown as Parameters<typeof registerUserDeletion>[0], {
      sqlStore: false,
      forget: (id) => h.auth.system.forgetUser(id),
    })
    // onWrite does nothing for the in-memory driver; afterCommit removes.
    await hooks.run('resource.onWrite', {
      resource: 'User',
      action: 'delete',
      record: { id: gone.id },
    })
    expect((await h.store.listUserSessions(gone.id)).length).toBeGreaterThan(0)
    await hooks.run('resource.afterCommit', {
      resource: 'User',
      action: 'delete',
      record: { id: gone.id },
    })
    expect(await h.store.listUserSessions(gone.id)).toHaveLength(0)
    expect(await h.store.listTokens(gone.id)).toHaveLength(0)
    expect(await h.store.listPasskeys(gone.id)).toHaveLength(0)
    expect(await h.store.countRecoveryCodes(gone.id)).toBe(0)
    expect(await h.store.listUserTeams(gone.id)).toHaveLength(0)
    expect(await h.store.listUserRoles(gone.id)).toEqual([])
    // The other user keeps everything.
    expect((await h.store.listUserSessions(stays.id)).length).toBeGreaterThan(0)
    expect(await h.store.listTokens(stays.id)).toHaveLength(1)
    expect(await h.store.countRecoveryCodes(stays.id)).toBe(1)
    expect(await h.store.listUserTeams(stays.id)).toHaveLength(staysTeams)
    expect(await h.store.listUserRoles(stays.id)).toEqual(['member'])
    // Idempotent.
    await h.auth.system.forgetUser(gone.id)
  })
})
