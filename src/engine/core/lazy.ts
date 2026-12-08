/**
 * Load something once, on first use, and try again after a failure.
 *
 * Why: heavy optional dependencies (the passkey library, strutvane-framework#35) cost time on
 * every `node strut` command and server boot when imported at the top of a module, also in apps
 * that never use them. Wrapping the dynamic `import()` here gives one shared promise, so callers
 * that race on the first use load it once. A rejected load is forgotten instead of cached, so a
 * passing failure (too many open files, a file being replaced during a deploy) does not disable
 * the feature until the process restarts.
 *
 * @module
 */

/**
 * Wrap `load` so it runs at most once at a time, and again only after a failure.
 *
 * @param load - The loader, usually `() => import('some-package')`.
 * @returns A function that resolves to what `load` resolved to. Concurrent calls share one load;
 *   once it succeeds every later call gets the same value; once it fails, the waiting callers get
 *   the error and the next call starts a fresh load.
 *
 * @example
 * const webauthn = lazy(() => import('@simplewebauthn/server'))
 * const { generateRegistrationOptions } = await webauthn()
 */
export function lazy<T>(load: () => Promise<T>): () => Promise<T> {
  let loading: Promise<T> | undefined
  return () => {
    loading ??= load().catch((error: unknown) => {
      loading = undefined
      throw error
    })
    return loading
  }
}
