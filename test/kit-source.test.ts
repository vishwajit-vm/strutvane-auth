/**
 * The `config/auth.ts` features editor behind `node strut auth:kit` (kit-source.ts): it edits only
 * the `true`/`false` of the `features` object (plus one marker comment), keeps every other
 * character, refuses what it does not fully understand, and never throws (fuzzed).
 */
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { authConfigSource, DEFAULT_AUTH_CONFIG } from '../src/install.ts'
import { featuresBlock, kitMarker, readKitSource, writeKitSource } from '../src/kit-source.ts'
import { AUTH_KIT_NAMES, KIT_FEATURE_KEYS, kitFeatures } from '../src/kits.ts'

/** The skeleton's config/auth.ts head, as apps have it (comments inside `features`). */
const SKELETON = `// Sign-in features, read by @strutvane/auth. { braces in a comment }
export default {
  features: {
    password: true,
    emailLink: false,
    // Public sign-up stays off: B2B apps are invite-only unless you decide otherwise.
    registration: false,
    emailVerification: true,
    passwordReset: true,
    passwordConfirmation: true,
    twoFactor: true,
    passkeys: false,
    apiTokens: true,
    teams: false,
    impersonation: false,
  },
  roles: {
    admin: { scope: 'global', permissions: ['*', 'user.viewAny'] },
  },
  wildcardExclude: ['user', 'features'],
  defaultRoles: [],
}
`

const expectReads = (source: string, kit: (typeof AUTH_KIT_NAMES)[number]) => {
  const read = readKitSource(source)
  expect(read.ok).toBe(true)
  if (!read.ok) return
  expect(read.kit).toBe(kit)
  for (const key of KIT_FEATURE_KEYS) expect(read.features[key], key).toBe(kitFeatures(kit)[key])
}

describe('readKitSource', () => {
  it('reads the skeleton file: entries as written, no kit recorded', () => {
    const read = readKitSource(SKELETON)
    expect(read).toEqual({
      ok: true,
      kit: undefined,
      features: {
        password: true,
        emailLink: false,
        registration: false,
        emailVerification: true,
        passwordReset: true,
        passwordConfirmation: true,
        twoFactor: true,
        passkeys: false,
        apiTokens: true,
        teams: false,
        impersonation: false,
      },
    })
  })

  it('reads the files install:auth writes, with their kit', () => {
    for (const kit of AUTH_KIT_NAMES) expectReads(authConfigSource(kit), kit)
    expectReads(DEFAULT_AUTH_CONFIG, 'full')
  })

  it('finds the object through defineAuthConfig( and defineConfig((env) => (', () => {
    for (const head of ['defineAuthConfig(', 'defineConfig((env) => (', '(']) {
      const tail = head.replace(/[^(]/g, '').replace(/\(/g, ')')
      const read = readKitSource(
        `import x from 'y'\nexport default ${head}{\n  features: { twoFactor: true },\n}${tail}\n`,
      )
      expect(read, head).toEqual({ ok: true, kit: undefined, features: { twoFactor: true } })
    }
  })

  it('an app without a features object reads as no entries', () => {
    expect(readKitSource('export default { roles: {} }')).toEqual({
      ok: true,
      kit: undefined,
      features: {},
    })
  })

  it('refuses what a kit cannot set', () => {
    const cases: readonly [string, RegExp][] = [
      ['const a = 1', /no `export default`/],
      ['export default config', /not an object/],
      ['export default defineConfig((env) => {\n return { features: {} }\n})', /plain object/],
      ['export default { features: base }', /not an object literal/],
      ['export default { features: { twoFactor: env.TWO_FACTOR } }', /not a plain true or false/],
      ['export default { features: { ...base, twoFactor: true } }', /other than/],
      ['export default { features: { twoFactor: true, twoFactor: false } }', /written twice/],
      ['export default { features: { twoFactor: true', /not closed/],
    ]
    for (const [source, reason] of cases) {
      const read = readKitSource(source)
      expect(read.ok, source).toBe(false)
      if (!read.ok) expect(read.reason, source).toMatch(reason)
    }
  })

  it('ignores a `features` key nested deeper, and braces inside strings and comments', () => {
    const source = `export default {
  roles: { features: { scope: 'global', permissions: ['{', "}"] } },
  note: \`\${'{'} }\`,
  /* features: { twoFactor: true } */
}
`
    expect(readKitSource(source)).toEqual({ ok: true, kit: undefined, features: {} })
  })
})

describe('writeKitSource', () => {
  it('changes only the values and the marker; every other line stays', () => {
    const edit = writeKitSource(SKELETON, kitFeatures('basic'), 'basic')
    expect(edit.ok).toBe(true)
    if (!edit.ok) return
    expect(edit.changed).toBe(true)
    expectReads(edit.source, 'basic')
    // Comments, roles and the untouched passwordReset survive byte for byte.
    expect(edit.source).toContain('// Public sign-up stays off')
    expect(edit.source).toContain('    passwordReset: true,\n')
    expect(edit.source).toContain("admin: { scope: 'global', permissions: ['*', 'user.viewAny'] },")
    expect(edit.source).toContain(`    ${kitMarker('basic')}\n`)
    // Missing switches are appended before the closing brace, indented like the others.
    expect(edit.source).toContain('    browserSessions: false,\n    screens: true,\n  },')
    const removed = SKELETON.split('\n').filter((line) => !edit.source.includes(line))
    expect(removed).toEqual(['    twoFactor: true,', '    apiTokens: true,'])
  })

  it('is idempotent: its own output changes nothing', () => {
    for (const kit of AUTH_KIT_NAMES) {
      const first = writeKitSource(SKELETON, kitFeatures(kit), kit)
      if (!first.ok) throw new Error(first.reason)
      const again = writeKitSource(first.source, kitFeatures(kit), kit)
      expect(again).toEqual({ ok: true, source: first.source, changed: false })
    }
  })

  it('switches back and forth without drift', () => {
    let source = SKELETON
    for (const kit of ['full', 'api', 'basic', 'headless', 'full'] as const) {
      const edit = writeKitSource(source, kitFeatures(kit), kit)
      if (!edit.ok) throw new Error(edit.reason)
      source = edit.source
      expectReads(source, kit)
    }
    const markers = source.match(/Auth kit:/g) ?? []
    expect(markers).toHaveLength(1)
  })

  it('adds a features object when there is none, and rewrites a one-line one', () => {
    const none = writeKitSource('export default {\n  roles: {},\n}\n', kitFeatures('api'), 'api')
    if (!none.ok) throw new Error(none.reason)
    expectReads(none.source, 'api')
    expect(none.source).toContain('  roles: {},')
    const oneLine = writeKitSource(
      'export default { features: { twoFactor: true, custom: true } }\n',
      kitFeatures('full'),
      'full',
    )
    if (!oneLine.ok) throw new Error(oneLine.reason)
    expectReads(oneLine.source, 'full')
    // A key that is not a kit switch is kept as written.
    expect(oneLine.source).toContain('custom: true,')
    const empty = writeKitSource('export default {}\n', kitFeatures('basic'), 'basic')
    if (!empty.ok) throw new Error(empty.reason)
    expectReads(empty.source, 'basic')
  })

  it('keeps Windows line endings', () => {
    const crlf = SKELETON.replaceAll('\n', '\r\n')
    const edit = writeKitSource(crlf, kitFeatures('full'), 'full')
    if (!edit.ok) throw new Error(edit.reason)
    expect(edit.source.replaceAll('\r\n', '')).not.toContain('\n')
    expectReads(edit.source, 'full')
  })

  it('an entry on the brace line is moved below the marker, never commented out', () => {
    const edit = writeKitSource(
      'export default {\n  features: { custom: false,\n    twoFactor: true,\n  },\n}\n',
      kitFeatures('api'),
      'api',
    )
    if (!edit.ok) throw new Error(edit.reason)
    expectReads(edit.source, 'api')
    const read = readKitSource(edit.source)
    expect(read.ok && read.features['custom']).toBe(false)
  })

  it('adds the comma a last entry without one needs', () => {
    const edit = writeKitSource(
      'export default {\n  features: {\n    twoFactor: true\n  },\n}\n',
      kitFeatures('api'),
      'api',
    )
    if (!edit.ok) throw new Error(edit.reason)
    expectReads(edit.source, 'api')
  })

  it('refuses the same sources readKitSource refuses, and a commented one-liner', () => {
    for (const source of [
      'export default { features: { twoFactor: env.X } }',
      'export default { features: { /* why */ twoFactor: true } }',
    ]) {
      const edit = writeKitSource(source, kitFeatures('api'), 'api')
      expect(edit.ok, source).toBe(false)
    }
  })

  it('featuresBlock prints a pasteable block with every switch', () => {
    const block = featuresBlock(kitFeatures('api'), 'api')
    expect(block.split('\n')).toHaveLength(KIT_FEATURE_KEYS.length + 3)
    expectReads(`export default {\n${block}\n}\n`, 'api')
  })
})

describe('fuzz: never throws, and every accepted edit reads back exactly', () => {
  it('arbitrary text', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 400 }), (text) => {
        const read = readKitSource(text)
        expect(typeof read.ok).toBe('boolean')
        const edit = writeKitSource(text, kitFeatures('basic'), 'basic')
        if (edit.ok) expectReads(edit.source, 'basic')
      }),
      { numRuns: 400 },
    )
  })

  it('config-shaped text built from tricky pieces', () => {
    const piece = fc.constantFrom(
      'export default ',
      'defineConfig((env) => (',
      '{',
      '}',
      ')',
      'features',
      ': ',
      'true',
      'false',
      ',',
      '\n',
      '// c {\n',
      '/* } */',
      "'{'",
      '"}"',
      // A template literal with a placeholder (written in pieces so it stays a plain string here).
      ['`$', '{"{"}`'].join(''),
      'twoFactor',
      'passkeys',
      '...x',
      'env.A',
      '// Auth kit: api\n',
    )
    fc.assert(
      fc.property(
        fc.array(piece, { maxLength: 40 }),
        fc.constantFrom(...AUTH_KIT_NAMES),
        (parts, kit) => {
          const text = parts.join('')
          const edit = writeKitSource(text, kitFeatures(kit), kit)
          if (edit.ok) expectReads(edit.source, kit)
        },
      ),
      { numRuns: 600 },
    )
  })
})
