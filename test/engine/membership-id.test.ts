// auth#32: the membership id module (generation, reading, the "not migrated" check, the retry
// without the column and its one-time warning).
import fc from 'fast-check'
import { describe, expect, test } from 'vitest'
import {
  isMissingMembershipColumn,
  membershipIdMissingWarning,
  membershipIdOf,
  newMembershipId,
  withMembershipColumn,
} from '../../src/engine/store/membership-id.ts'
import { UUID_V4 } from '../support/store-contract.ts'

const pgMissing = (column: string) =>
  Object.assign(new Error(`column "${column}" of relation "team_members" does not exist`), {
    code: '42703',
  })

describe('newMembershipId', () => {
  test('a lowercase version 4 UUID, never the same twice (100,000 draws)', () => {
    const seen = new Set<string>()
    for (let i = 0; i < 100_000; i++) {
      const id = newMembershipId()
      expect(id).toMatch(UUID_V4)
      seen.add(id)
    }
    expect(seen.size).toBe(100_000)
  })

  test('reads back as itself', () => {
    const id = newMembershipId()
    expect(membershipIdOf(id)).toBe(id)
  })
})

describe('membershipIdOf', () => {
  test('anything that is not a canonical lowercase UUID reads as no id (never matches)', () => {
    for (const value of [
      undefined,
      null,
      '',
      42,
      0n,
      {},
      '3B241101-E2BB-4255-8CAF-4136C566A962',
      '{3b241101-e2bb-4255-8caf-4136c566a962}',
      ' 3b241101-e2bb-4255-8caf-4136c566a962',
      '3b241101-e2bb-4255-8caf-4136c566a962 ',
      '3b241101e2bb42558caf4136c566a962',
      '3b241101-e2bb-4255-8caf-4136c566a96',
      '3b241101-e2bb-4255-8caf-4136c566a962\n',
    ])
      expect(membershipIdOf(value), String(value)).toBeNull()
  })

  test('fuzz: whatever it accepts is exactly a canonical lowercase UUID', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.uuid(), fc.anything()), (value) => {
        const read = membershipIdOf(value)
        if (read !== null) {
          expect(read).toBe(value)
          expect(read).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
        }
      }),
    )
  })
})

describe('isMissingMembershipColumn', () => {
  test('only the two auth#32 columns, on every engine', () => {
    expect(isMissingMembershipColumn(pgMissing('membership_id'))).toBe(true)
    expect(isMissingMembershipColumn(pgMissing('team_membership_id'))).toBe(true)
    expect(
      isMissingMembershipColumn(
        Object.assign(new Error("Unknown column 'membership_id' in 'field list'"), { errno: 1054 }),
      ),
    ).toBe(true)
    expect(
      isMissingMembershipColumn(
        Object.assign(new Error('table team_members has no column named membership_id'), {
          code: 'ERR_SQLITE_ERROR',
        }),
      ),
    ).toBe(true)
    expect(isMissingMembershipColumn(pgMissing('team_id'))).toBe(false)
    expect(isMissingMembershipColumn(pgMissing('membership_ids'))).toBe(false)
    expect(isMissingMembershipColumn(new Error('membership_id'))).toBe(false)
    expect(isMissingMembershipColumn('membership_id')).toBe(false)
  })
})

describe('withMembershipColumn', () => {
  test('with the column: one attempt, no warning', async () => {
    const attempts: boolean[] = []
    let warned = 0
    expect(
      await withMembershipColumn(
        async (withId) => {
          attempts.push(withId)
          return 'ok'
        },
        () => warned++,
      ),
    ).toBe('ok')
    expect(attempts).toEqual([true])
    expect(warned).toBe(0)
  })

  test('without the column: warns, then runs once more without it', async () => {
    const attempts: boolean[] = []
    let warned = 0
    const result = await withMembershipColumn(
      async (withId) => {
        attempts.push(withId)
        if (withId) throw pgMissing('membership_id')
        return 'without'
      },
      () => warned++,
    )
    expect(result).toBe('without')
    expect(attempts).toEqual([true, false])
    expect(warned).toBe(1)
  })

  test('any other error is not retried (fail closed)', async () => {
    const attempts: boolean[] = []
    const failure = Object.assign(new Error('duplicate key'), { code: '23505' })
    await expect(
      withMembershipColumn(
        async (withId) => {
          attempts.push(withId)
          throw failure
        },
        () => undefined,
      ),
    ).rejects.toBe(failure)
    expect(attempts).toEqual([true])
  })
})

describe('membershipIdMissingWarning', () => {
  test('says it once per store, and names the fix', () => {
    const said: string[] = []
    const warn = membershipIdMissingWarning({ warn: (m) => said.push(m) })
    warn()
    warn()
    expect(said).toHaveLength(1)
    expect(said[0]).toContain('node strut auth:migration then node strut migrate')
    expect(() => membershipIdMissingWarning(undefined)()).not.toThrow()
  })
})
