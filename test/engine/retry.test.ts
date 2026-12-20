/** The guards' retry on a serialization conflict (PostgreSQL REPEATABLE READ / SERIALIZABLE). */
import { describe, expect, it } from 'vitest'
import { isRetryableConflict, retryOnConflict } from '../../src/engine/store/retry.ts'

const conflict = (code: string) => Object.assign(new Error('could not serialize access'), { code })

describe('retryOnConflict', () => {
  it('recognises 40001 and 40P01, also wrapped in a cause, and nothing else', () => {
    expect(isRetryableConflict(conflict('40001'))).toBe(true)
    expect(isRetryableConflict(conflict('40P01'))).toBe(true)
    expect(isRetryableConflict(new Error('orm', { cause: conflict('40001') }))).toBe(true)
    expect(isRetryableConflict(conflict('23505'))).toBe(false)
    expect(isRetryableConflict(new Error('plain'))).toBe(false)
    expect(isRetryableConflict('40001')).toBe(false)
    expect(isRetryableConflict(Object.assign(new Error('x'), { code: 40001 }))).toBe(false)
  })

  it('runs the whole attempt again after a conflict and returns its answer', async () => {
    let calls = 0
    const answer = await retryOnConflict(async () => {
      calls++
      if (calls < 3) throw conflict('40001')
      return 'ok'
    })
    expect(answer).toBe('ok')
    expect(calls).toBe(3)
  })

  it('fails closed: after four attempts the conflict is thrown, never swallowed', async () => {
    let calls = 0
    const attempt = retryOnConflict(async () => {
      calls++
      throw conflict('40001')
    })
    await expect(attempt).rejects.toMatchObject({ code: '40001' })
    expect(calls).toBe(4)
  })

  it('never retries any other error', async () => {
    let calls = 0
    await expect(
      retryOnConflict(async () => {
        calls++
        throw conflict('23505')
      }),
    ).rejects.toMatchObject({ code: '23505' })
    expect(calls).toBe(1)
  })
})
