/**
 * A size cap for the provider's per-resource-type caches.
 *
 * Why: resource types come from permission strings (`'<type>.<action>'`). They are normally the
 * app's model names, but `PermissionProvider.can()` may be called by hand-written routes or other
 * packages with any well-formed name, and a wildcard grant (`'*'`) answers for every one of them.
 * A cache keyed by type without a cap would grow with every new name it is asked about. With a cap,
 * the least recently stored entry goes first; a dropped entry is only rebuilt on its next use,
 * never answered differently.
 *
 * @module
 */

/** More resource types than any app has: past this, the oldest cached entry is dropped. */
export const MAX_CACHED_TYPES = 1024

/**
 * Store `value` under `key` as the newest entry, dropping the oldest entries past `max`.
 *
 * @example
 * const cache = new Map<string, number>()
 * remember(cache, 'project', 1) // cache.size === 1
 */
export function remember<K, V>(
  map: Map<K, V>,
  key: K,
  value: V,
  max: number = MAX_CACHED_TYPES,
): void {
  map.delete(key)
  map.set(key, value)
  while (map.size > max) {
    const oldest = map.keys().next()
    if (oldest.done === true) return
    map.delete(oldest.value)
  }
}
