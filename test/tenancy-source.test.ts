// B-08: `node strut list` shows the team commands only where teams are on. The CLI asks each
// command's `hidden` synchronously before any app config is loaded, so auth reads the plain-data
// `config/tenancy.ts` as TEXT (never runs it). These cases pin what counts as "on".
import fc from 'fast-check'
import { describe, expect, test } from 'vitest'
import { tenancyEnabledInSource } from '../src/tenancy-settings.ts'

/** The skeleton's file, as `npm create strutvane` writes it (teams off). */
const SKELETON = `// Teams: each customer company sees only its own data. \`node strut migrate\` and \`db:seed\` read
// this file directly (a plain object, not a defineConfig file), so keep it plain data.
//
// Teams are off. The installer writes \`enabled: true\` when you answer yes to teams. Isolation is
// the ORM's tenant scope, plus PostgreSQL row-level security as a second lock (ADR-0007) when the
// database is PostgreSQL.
export default {
  enabled: false,
  /** The column that holds each row's team. */
  column: 'tenant_id',
}
`

describe('tenancyEnabledInSource', () => {
  test('the skeleton file: off as written, on once the installer flips it', () => {
    expect(tenancyEnabledInSource(SKELETON)).toBe(false)
    expect(tenancyEnabledInSource(SKELETON.replace('enabled: false', 'enabled: true'))).toBe(true)
  })

  test.each([
    ['JSON-style keys', 'export default { "enabled": true }', true],
    ['single quotes', "export default { 'enabled': true, column: 'tenant_id' }", true],
    ['one line', "export default {enabled:true,column:'t'}", true],
    ['CRLF', 'export default {\r\n  enabled: true,\r\n}\r\n', true],
    ['the last key wins', 'export default { enabled: true, enabled: false }', false],
    ['nested enabled does not count', 'export default { rls: { enabled: true } }', false],
    ['an array value does not count', 'export default { list: [{ enabled: true }] }', false],
    [
      'a comment does not count',
      'export default {\n  // enabled: true\n  enabled: false,\n}',
      false,
    ],
    ['a block comment does not count', 'export default { /* enabled: true */ }', false],
    ['a string does not count', "export default { note: 'enabled: true' }", false],
    ['a computed value is off', 'export default { enabled: process.env.TEAMS === "1" }', false],
    ['a spread is off', 'export default { ...base, enabled: true }', false],
    ['a call is off', 'export default defineConfig({ enabled: true })', false],
    ['no default export', 'export const tenancy = { enabled: true }', false],
    ['truthy but not true', 'export default { enabled: 1 }', false],
    ['an unclosed object', 'export default { enabled: true', false],
    ['an empty file', '', false],
  ])('%s', (_name, source, expected) => {
    expect(tenancyEnabledInSource(source)).toBe(expected)
  })

  test('fuzz: never throws on any text', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 400 }), (text) => {
        expect(typeof tenancyEnabledInSource(`export default {${text}`)).toBe('boolean')
        expect(typeof tenancyEnabledInSource(text)).toBe('boolean')
      }),
      { numRuns: 500 },
    )
  })
})
