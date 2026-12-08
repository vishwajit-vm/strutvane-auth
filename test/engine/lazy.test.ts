/**
 * `lazy()`: load once on first use, share the load between racing callers, retry after a failure.
 */
import { describe, expect, test } from 'vitest'
import { lazy } from '../../src/engine/core/lazy.ts'

describe('lazy', () => {
  test('does not load until the first call', () => {
    let calls = 0
    lazy(async () => ++calls)
    expect(calls).toBe(0)
  })

  test('loads once and gives every later call the same value', async () => {
    let calls = 0
    const get = lazy(async () => ({ n: ++calls }))
    const first = await get()
    expect(await get()).toBe(first)
    expect(calls).toBe(1)
  })

  test('callers racing on the first use share one load', async () => {
    let calls = 0
    const get = lazy(async () => ++calls)
    expect(await Promise.all([get(), get(), get()])).toEqual([1, 1, 1])
    expect(calls).toBe(1)
  })

  test('a failed load reaches its callers and the next call loads again', async () => {
    let calls = 0
    const get = lazy(async () => {
      calls += 1
      if (calls === 1) throw new Error('EMFILE: too many open files')
      return 'loaded'
    })
    await expect(Promise.all([get(), get()])).rejects.toThrow('EMFILE')
    expect(calls).toBe(1)
    expect(await get()).toBe('loaded')
    expect(await get()).toBe('loaded')
    expect(calls).toBe(2)
  })
})
