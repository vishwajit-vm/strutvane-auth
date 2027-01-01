/**
 * Packaging guard: this package must share the app's single kernel, `@strutvane/framework`.
 *
 * Why: contracts, core, devkit and cli were folded into `@strutvane/framework` (framework
 * CONSOLIDATION.md). A package that still depends on `@strutvane/core` or `@strutvane/contracts`
 * installs a second kernel next to the framework's own. Container tokens are `Symbol()`s and
 * error checks use `instanceof`, so across two kernels the logger token is not found and a
 * `NotFoundError` renders as a 500. The framework must be a **peer** (the app owns the one copy),
 * on a range that excludes `0.1.0-next.0`, which was published before the merge and has no
 * `./core` or `./contracts` subpath.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

type Deps = Readonly<Record<string, string>>
interface Manifest {
  readonly dependencies?: Deps
  readonly devDependencies?: Deps
  readonly peerDependencies?: Deps
  readonly engines?: { readonly node?: string }
  readonly strutvane?: { readonly compat?: string }
}

const root = fileURLToPath(new URL('..', import.meta.url))
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as Manifest
const FRAMEWORK = '@strutvane/framework'
const ABSORBED = /^@strutvane\/(core|contracts|devkit|cli)$/
const PRODUCT = /^@strutvane\/(auth|ui|logs|log-viewer|files)$/
const ABSORBED_IMPORT =
  /(?:from|import)\s*\(?\s*['"]@strutvane\/(?:core|contracts|devkit|cli)(?:\/[^'"]*)?['"]/

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return sourceFiles(path)
    return /\.(m?ts|tsx)$/.test(name) ? [path] : []
  })
}

const fields = ['dependencies', 'devDependencies', 'peerDependencies'] as const

describe('packaging: one kernel', () => {
  it('declares no absorbed package (@strutvane/core, contracts, devkit, cli)', () => {
    const found = fields.flatMap((f) => Object.keys(pkg[f] ?? {}).filter((n) => ABSORBED.test(n)))
    expect(found).toEqual([])
  })

  it('peer-depends on the merged framework and never bundles or pins its own copy', () => {
    expect(pkg.dependencies?.[FRAMEWORK]).toBeUndefined()
    const range = pkg.peerDependencies?.[FRAMEWORK]
    // CONSISTENCY #128/#137: the 0.5 core train, plain 0.x (0.2 brought lowercase error codes #123
    // and the `field` member on validation issues #69, which this package relies on). Each 0.x
    // minor is a new line: the CLI refuses an add-on whose compat range doesn't accept it (exit 7).
    // 0.5.6 is the floor since auth 0.5.4: the role map reads its ResourceCatalogToken (B-02).
    // ^0.6.0 too since auth 0.5.9: framework 0.6.0 is npm `latest`; the lockstep 0.6.0 train follows.
    // ^0.7.0 ahead of its release, tested locally against the framework 0.7.0 tarball; ^0.8.0 now
    // that framework 0.8.0 is npm `latest`.
    expect(range).toBe('^0.5.6 || ^0.6.0 || ^0.7.0 || ^0.8.0')
    // The dev copy we test against is the framework new apps get (npm `latest`), so tests see
    // what apps run (the 2026-11-30 skeleton regression passed here on an older copy); the compat
    // range matches the peer.
    expect(pkg.devDependencies?.[FRAMEWORK]).toBe('0.8.0')
    expect(pkg.strutvane?.compat).toBe('^0.5.6 || ^0.6.0 || ^0.7.0 || ^0.8.0')
  })

  it('depends on no other product package', () => {
    const found = fields.flatMap((f) => Object.keys(pkg[f] ?? {}).filter((n) => PRODUCT.test(n)))
    expect(found).toEqual([])
  })

  it('requires Node >=24.3 (earlier 24.x break arguments in PowerShell)', () => {
    expect(pkg.engines?.node).toBe('>=24.3')
  })

  it('imports the kernel only through @strutvane/framework subpaths', () => {
    const offenders = sourceFiles(join(root, 'src')).filter((file) =>
      ABSORBED_IMPORT.test(readFileSync(file, 'utf8')),
    )
    expect(offenders).toEqual([])
  })
})
