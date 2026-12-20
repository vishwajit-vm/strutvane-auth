// How the SQL stores recognise "the 0.5.3 token columns are not migrated yet": by driver error
// code (and the exact SQLite message), never by free error text, and only for auth's own columns.
import { DatabaseSync } from 'node:sqlite'
import { PGlite } from '@electric-sql/pglite'
import { describe, expect, test } from 'vitest'
import { isMissingTokenTeamColumn } from '../src/engine/store/columns.ts'

const err = (message: string, extra: Record<string, unknown> = {}): Error =>
  Object.assign(new Error(message), extra)

describe('isMissingTokenTeamColumn', () => {
  test('driver codes for the 0.5.3 columns', () => {
    expect(
      isMissingTokenTeamColumn(err('column "team_id" does not exist', { code: '42703' })),
    ).toBe(true)
    expect(
      isMissingTokenTeamColumn(
        err("Unknown column 'team_member_seq' in 'field list'", { errno: 1054 }),
      ),
    ).toBe(true)
    expect(
      isMissingTokenTeamColumn(
        err("Unknown column 'team_id' in 'where clause'", { code: 'ER_BAD_FIELD_ERROR' }),
      ),
    ).toBe(true)
    expect(
      isMissingTokenTeamColumn(err('no such column: team_id', { code: 'ERR_SQLITE_ERROR' })),
    ).toBe(true)
    // Wrapped by the ORM or a driver: the cause chain counts.
    const wrapped = new Error('query failed', {
      cause: err('column "team_member_seq" of relation "personal_access_tokens" does not exist', {
        code: '42703',
      }),
    })
    expect(isMissingTokenTeamColumn(wrapped)).toBe(true)
  })

  test('anything else is not a missing 0.5.3 column', () => {
    // Free text without a driver code: not trusted.
    expect(isMissingTokenTeamColumn(new Error('column "team_id" does not exist'))).toBe(false)
    expect(isMissingTokenTeamColumn(new Error('Unknown column team_id; no such column'))).toBe(
      false,
    )
    // The right code for another column.
    expect(isMissingTokenTeamColumn(err('column "team" does not exist', { code: '42703' }))).toBe(
      false,
    )
    expect(
      isMissingTokenTeamColumn(err('column "old_team_id" does not exist', { code: '42703' })),
    ).toBe(false)
    expect(isMissingTokenTeamColumn(err("Unknown column 'name'", { errno: 1054 }))).toBe(false)
    expect(
      isMissingTokenTeamColumn(err('no such column: team_id_x', { code: 'ERR_SQLITE_ERROR' })),
    ).toBe(false)
    // Another error that mentions the column.
    expect(isMissingTokenTeamColumn(err('duplicate key value team_id', { code: '23505' }))).toBe(
      false,
    )
    expect(isMissingTokenTeamColumn('no such column: team_id')).toBe(false)
    expect(isMissingTokenTeamColumn(undefined)).toBe(false)
  })

  test('the real engines: SQLite and PostgreSQL (PGlite)', async () => {
    const db = new DatabaseSync(':memory:')
    db.exec('CREATE TABLE personal_access_tokens (id TEXT, user_id TEXT)')
    const sqliteError = (sql: string): unknown => {
      try {
        db.exec(sql)
      } catch (error) {
        return error
      }
      throw new Error(`expected ${sql} to fail`)
    }
    expect(
      isMissingTokenTeamColumn(
        sqliteError("DELETE FROM personal_access_tokens WHERE team_id = 'x'"),
      ),
    ).toBe(true)
    expect(
      isMissingTokenTeamColumn(
        sqliteError("INSERT INTO personal_access_tokens (id, team_member_seq) VALUES ('a', 1)"),
      ),
    ).toBe(true)
    expect(
      isMissingTokenTeamColumn(sqliteError("DELETE FROM personal_access_tokens WHERE nope = 'x'")),
    ).toBe(false)
    db.close()

    const pg = new PGlite()
    try {
      await pg.exec('CREATE TABLE personal_access_tokens (id TEXT, user_id TEXT)')
      const pgError = async (sql: string): Promise<unknown> =>
        pg.query(sql).then(
          () => {
            throw new Error(`expected ${sql} to fail`)
          },
          (error: unknown) => error,
        )
      expect(
        isMissingTokenTeamColumn(
          await pgError("DELETE FROM personal_access_tokens WHERE team_id = 'x'"),
        ),
      ).toBe(true)
      expect(
        isMissingTokenTeamColumn(
          await pgError("DELETE FROM personal_access_tokens WHERE nope = 'x'"),
        ),
      ).toBe(false)
    } finally {
      await pg.close()
    }
  })
})
