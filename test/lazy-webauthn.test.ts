/**
 * `@simplewebauthn/server` is loaded on first passkey use, never at boot (strutvane-framework#35).
 *
 * Why a source scan: importing it cost 0.2–0.5 s on every `node strut` command and server start,
 * also in apps that never use passkeys, and a value import anywhere in `src/` brings that back
 * without any test failing (passkeys keep working either way). Type-only imports are erased at
 * build time and cost nothing, so they are allowed.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'

const SRC = join(import.meta.dirname, '..', 'src')

function sourceFiles(): string[] {
  return (readdirSync(SRC, { recursive: true, withFileTypes: true }) as import('node:fs').Dirent[])
    .filter((entry) => entry.isFile() && entry.name.endsWith('.ts'))
    .map((entry) => join(entry.parentPath, entry.name))
}

/** Every static `import … from '@simplewebauthn/server'` that is not `import type`. */
function eagerImports(text: string): string[] {
  // The specifier list holds only names, braces, commas, `*` and whitespace, never a quote, so a
  // match can't run on into the next statement (this codebase writes no semicolons).
  const statements = text.match(
    /import\s+(?!type\b)[\w$*{},\s]+?\s+from\s+['"]@simplewebauthn\/server['"]/g,
  )
  return statements ?? []
}

describe('the passkey library is lazy', () => {
  test('no file in src/ imports @simplewebauthn/server as a value at the top level', () => {
    const offenders = sourceFiles().flatMap((file) =>
      eagerImports(readFileSync(file, 'utf8')).map((statement) => `${file}: ${statement}`),
    )
    expect(offenders).toEqual([])
  })

  test('the scan catches an eager import and lets a type-only one through', () => {
    expect(
      eagerImports("import { verifyRegistrationResponse } from '@simplewebauthn/server'"),
    ).toHaveLength(1)
    expect(
      eagerImports("import type { RegistrationResponseJSON } from '@simplewebauthn/server'"),
    ).toEqual([])
    expect(eagerImports("import type * as WebAuthn from '@simplewebauthn/server'")).toEqual([])
    expect(eagerImports("import * as WebAuthn from '@simplewebauthn/server'")).toHaveLength(1)
    const twoImports = [
      "import { createHmac } from 'node:crypto'",
      "import type * as WebAuthn from '@simplewebauthn/server'",
    ].join('\n')
    expect(eagerImports(twoImports)).toEqual([])
  })
})
