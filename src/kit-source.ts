/**
 * Reads and edits the `features` object of an app's `config/auth.ts` source, for
 * `node strut auth:kit` (RFC-0030 §2).
 *
 * Why its own small editor: the framework's app patcher edits provider and config lists only, and
 * auth adds no parser dependency for one object (supply chain, ECOSYSTEM §6). So this edits as
 * little as possible and refuses everything it does not fully understand:
 *
 * - it finds `export default`, then the config object right after it (`{`, `defineAuthConfig({`
 *   or `defineConfig((env) => ({`); a function body (`=> {`) is refused;
 * - inside that object it finds the `features` property, whose value must be an object literal
 *   holding only `key: true` / `key: false` entries and comments. Anything else (a spread, an
 *   `env.X` value, a computed key) is refused, because a kit cannot know what it means;
 * - an edit replaces only the `true` / `false` of keys whose value changes, appends missing keys
 *   before the closing brace, and keeps one marker comment (`// Auth kit: full …`) up to date.
 *   Every other character of the file, comments included, stays as it was;
 * - the result is parsed again and must hold exactly the requested values, or the edit is refused.
 *
 * Strings, template literals and comments are skipped while scanning, so a `{` inside them never
 * counts. Nothing here throws on any input (`test/kit-source.test.ts` fuzzes it): it answers
 * `{ ok: false, reason }` instead, and the command then prints the block to paste by hand.
 *
 * @module
 */
import { type AuthKitName, isAuthKitName, KIT_FEATURE_KEYS, type KitFeature } from './kits.ts'

/** Where a boolean value sits in the source. */
interface ValueSpan {
  readonly start: number
  readonly end: number
  readonly value: boolean
}

/** The parsed `features` object. */
interface FeaturesBlock {
  /** Offset of `{` and of the matching `}`. */
  readonly open: number
  readonly close: number
  /** Known keys with their literal values. */
  readonly values: ReadonlyMap<string, ValueSpan>
  /** The end offset of the last entry's value, and whether a comma follows it. */
  readonly last: { readonly end: number; readonly comma: boolean } | undefined
  /** The marker comment, when present. */
  readonly marker:
    | { readonly start: number; readonly end: number; readonly kit: string }
    | undefined
}

/** The config object and, when present, its `features` property. */
interface ConfigObject {
  readonly open: number
  readonly close: number
  readonly features: FeaturesBlock | undefined
}

/** What {@link readKitSource} found. */
export type KitSourceRead =
  | {
      readonly ok: true
      /** The `features` entries as written (keys the file leaves out are absent). */
      readonly features: Readonly<Record<string, boolean>>
      /** The kit named by the marker comment, when there is one. */
      readonly kit: AuthKitName | undefined
    }
  | { readonly ok: false; readonly reason: string }

/** What {@link writeKitSource} produced. */
export type KitSourceEdit =
  | { readonly ok: true; readonly source: string; readonly changed: boolean }
  | { readonly ok: false; readonly reason: string }

/** The marker comment `auth:kit` keeps inside `features`. */
const MARKER = /^\/\/\s*auth kit:\s*([a-z]+)\b/i

/** The marker line written for `kit`. */
export const kitMarker = (kit: AuthKitName): string =>
  `// Auth kit: ${kit}. Switch with: node strut auth:kit <api|headless|basic|full>`

const IDENT = /[A-Za-z0-9_$]/

/**
 * A scanner over source text that skips comments, strings and template literals. Returns the
 * offset just past a skipped construct, or `undefined` when `i` starts none.
 */
function skip(source: string, i: number): number | undefined {
  const c = source[i]
  const next = source[i + 1]
  if (c === '/' && next === '/') {
    const end = source.indexOf('\n', i)
    return end === -1 ? source.length : end
  }
  if (c === '/' && next === '*') {
    const end = source.indexOf('*/', i + 2)
    return end === -1 ? source.length : end + 2
  }
  if (c === "'" || c === '"') {
    let j = i + 1
    while (j < source.length && source[j] !== c && source[j] !== '\n')
      j += source[j] === '\\' ? 2 : 1
    return Math.min(j + 1, source.length)
  }
  if (c === '`') return skipTemplate(source, i + 1)
  return undefined
}

/** Skip a template literal body (after the opening backtick), `${ … }` expressions included. */
function skipTemplate(source: string, from: number): number {
  let j = from
  while (j < source.length) {
    const ch = source[j]
    if (ch === '\\') j += 2
    else if (ch === '`') return j + 1
    else if (ch === '$' && source[j + 1] === '{') {
      const close = matching(source, j + 1)
      if (close === undefined) return source.length
      j = close + 1
    } else j += 1
  }
  return source.length
}

/** The offset of the bracket closing the one at `open` (`{`, `(` or `[`), skipping text. */
function matching(source: string, open: number): number | undefined {
  const pairs: Readonly<Record<string, string>> = { '{': '}', '(': ')', '[': ']' }
  const stack: string[] = []
  let i = open
  while (i < source.length) {
    const skipped = skip(source, i)
    if (skipped !== undefined) {
      i = skipped
      continue
    }
    const c = source[i] ?? ''
    const close = pairs[c]
    if (close !== undefined) stack.push(close)
    else if (c === '}' || c === ')' || c === ']') {
      if (stack.pop() !== c) return undefined
      if (stack.length === 0) return i
    }
    i += 1
  }
  return undefined
}

/** The next offset at or after `i` that is not whitespace or a comment. */
function nextToken(source: string, i: number): number {
  let j = i
  while (j < source.length) {
    if (/\s/.test(source[j] ?? '')) j += 1
    else if (source[j] === '/' && (source[j + 1] === '/' || source[j + 1] === '*'))
      j = skip(source, j) ?? j + 1
    else break
  }
  return j
}

/** The offset of the structural `export default`, or `undefined`. */
function exportDefault(source: string): number | undefined {
  let i = 0
  while (i < source.length) {
    const skipped = skip(source, i)
    if (skipped !== undefined) {
      i = skipped
      continue
    }
    if (
      source.startsWith('export', i) &&
      !IDENT.test(source[i - 1] ?? '') &&
      /^export\s+default\b/.test(source.slice(i, i + 40))
    )
      return i + (/^export\s+default/.exec(source.slice(i))?.[0].length ?? 0)
    i += 1
  }
  return undefined
}

/**
 * Find the config object after `export default`: the first `{` reached through only `(` and
 * call/arrow syntax, and only when it is an object (preceded by `default` or `(`).
 */
function configObject(source: string): ConfigObject | { readonly reason: string } {
  const after = exportDefault(source)
  if (after === undefined) return { reason: 'config/auth.ts has no `export default`' }
  let i = after
  while (i < source.length) {
    const skipped = skip(source, i)
    if (skipped !== undefined) {
      i = skipped
      continue
    }
    const c = source[i]
    if (c === '{') break
    if (c === ';') return { reason: 'the default export is not an object' }
    i += 1
  }
  if (i >= source.length) return { reason: 'the default export is not an object' }
  // `=> {` is a function body, not the object: refuse rather than edit code.
  const before = source.slice(after, i).replace(/\s+/g, '')
  if (!/^(?:[A-Za-z_$][\w$]*\(|\(\w*\)=>\(|\(|[A-Za-z_$][\w$]*\(\(\w*\)=>\()*$/.test(before))
    return { reason: 'the default export is not a plain object literal' }
  const close = matching(source, i)
  if (close === undefined) return { reason: 'the config object is not closed' }
  const features = findFeatures(source, i, close)
  if (features !== undefined && 'reason' in features) return features
  return { open: i, close, features }
}

/** Find and parse the `features` property of the object spanning `open`..`close`. */
function findFeatures(
  source: string,
  open: number,
  close: number,
): FeaturesBlock | { readonly reason: string } | undefined {
  let i = open + 1
  let found: number | undefined
  while (i < close) {
    const skipped = skip(source, i)
    if (skipped !== undefined) {
      // A quoted key: 'features': {...}
      const text = source.slice(i, skipped)
      if ((text === "'features'" || text === '"features"') && atKeyPosition(source, open, i)) {
        const colon = nextToken(source, skipped)
        if (source[colon] === ':') {
          found = nextToken(source, colon + 1)
          break
        }
      }
      i = skipped
      continue
    }
    const c = source[i] ?? ''
    if (c === '{' || c === '(' || c === '[') {
      i = (matching(source, i) ?? close) + 1
      continue
    }
    if (
      source.startsWith('features', i) &&
      !IDENT.test(source[i - 1] ?? '') &&
      !IDENT.test(source[i + 8] ?? '') &&
      atKeyPosition(source, open, i)
    ) {
      const colon = nextToken(source, i + 8)
      if (source[colon] === ':') {
        found = nextToken(source, colon + 1)
        break
      }
    }
    i += 1
  }
  if (found === undefined) return undefined
  if (source[found] !== '{')
    return { reason: '`features` is not an object literal of true/false values' }
  const end = matching(source, found)
  if (end === undefined || end > close) return { reason: '`features` is not closed' }
  return parseFeatures(source, found, end)
}

/** True when `at` starts a property key: after the object's `{` or a `,`, ignoring comments. */
function atKeyPosition(source: string, open: number, at: number): boolean {
  let j = at - 1
  while (j > open) {
    const c = source[j] ?? ''
    if (/\s/.test(c)) {
      j -= 1
      continue
    }
    // A line comment ending just before: step to its line start.
    const lineStart = source.lastIndexOf('\n', j) + 1
    const line = source.slice(lineStart, j + 1)
    const comment = commentStart(line)
    if (comment !== undefined) {
      j = lineStart + comment - 1
      continue
    }
    if (c === '/' && source[j - 1] === '*') {
      const startComment = source.lastIndexOf('/*', j - 2)
      if (startComment <= open) return false
      j = startComment - 1
      continue
    }
    return c === ','
  }
  return true
}

/** The offset of a `//` comment in a line, outside strings; `undefined` when none. */
function commentStart(line: string): number | undefined {
  let i = 0
  while (i < line.length) {
    const c = line[i]
    if (c === '/' && line[i + 1] === '/') return i
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1
      while (j < line.length && line[j] !== c) j += line[j] === '\\' ? 2 : 1
      i = j + 1
      continue
    }
    i += 1
  }
  return undefined
}

/** Parse `{ key: true, … }` with comments; anything else refuses. */
function parseFeatures(
  source: string,
  open: number,
  close: number,
): FeaturesBlock | { readonly reason: string } {
  const values = new Map<string, ValueSpan>()
  let marker: FeaturesBlock['marker']
  let last: FeaturesBlock['last']
  let i = open + 1
  for (;;) {
    // Whitespace and comments; a marker comment is remembered.
    while (i < close) {
      const c = source[i] ?? ''
      if (/\s/.test(c)) {
        i += 1
        continue
      }
      if (c === '/' && (source[i + 1] === '/' || source[i + 1] === '*')) {
        const end = skip(source, i) ?? close
        const kit = MARKER.exec(source.slice(i, end))?.[1]
        if (kit !== undefined && source[i + 1] === '/') {
          if (marker !== undefined) return { reason: 'two "Auth kit" comments in `features`' }
          marker = { start: i, end, kit: kit.toLowerCase() }
        }
        i = end
        continue
      }
      break
    }
    if (i >= close) break
    const key = /^(?:([A-Za-z_$][\w$]*)|'([A-Za-z_$][\w$]*)'|"([A-Za-z_$][\w$]*)")\s*:\s*/.exec(
      source.slice(i, close),
    )
    if (!key) return { reason: `\`features\` holds something other than \`key: true|false\`` }
    const name = key[1] ?? key[2] ?? key[3] ?? ''
    const valueAt = i + key[0].length
    const literal = /^(true|false)(?![\w$])/.exec(source.slice(valueAt, close))
    if (!literal)
      return { reason: `\`features.${name}\` is not a plain true or false, so no kit can set it` }
    if (values.has(name)) return { reason: `\`features.${name}\` is written twice` }
    const end = valueAt + (literal[1]?.length ?? 0)
    values.set(name, { start: valueAt, end, value: literal[1] === 'true' })
    const after = nextToken(source, end)
    if (after >= close) {
      last = { end, comma: false }
      i = after
      break
    }
    if (source[after] !== ',') return { reason: `unexpected text after \`features.${name}\`` }
    last = { end, comma: true }
    i = after + 1
  }
  return { open, close, values, last, marker }
}

/**
 * Read the `features` entries and the kit marker of a `config/auth.ts` source.
 *
 * @example
 * readKitSource('export default { features: { twoFactor: true } }') // { ok: true, features: { twoFactor: true }, kit: undefined }
 */
export function readKitSource(source: string): KitSourceRead {
  try {
    const object = configObject(source)
    if ('reason' in object) return { ok: false, reason: object.reason }
    const block = object.features
    const features: Record<string, boolean> = {}
    for (const [key, span] of block?.values ?? []) features[key] = span.value
    const named = block?.marker?.kit
    return { ok: true, features, kit: isAuthKitName(named) ? named : undefined }
  } catch (error) {
    // Defensive: the scanner is written not to throw; a bug must still never crash the command.
    return { ok: false, reason: error instanceof Error ? error.message : 'unreadable source' }
  }
}

/** The indentation of the line holding `offset`. */
function indentAt(source: string, offset: number): string {
  const start = source.lastIndexOf('\n', offset - 1) + 1
  return /^[ \t]*/.exec(source.slice(start))?.[0] ?? ''
}

/** One text replacement. */
interface Splice {
  readonly start: number
  readonly end: number
  readonly text: string
}

function apply(source: string, splices: readonly Splice[]): string {
  let out = source
  for (const s of [...splices].sort((a, b) => b.start - a.start))
    out = out.slice(0, s.start) + s.text + out.slice(s.end)
  return out
}

/**
 * Set `features` in a `config/auth.ts` source to exactly `features` (every kit switch), and the
 * marker comment to `kit`. `passwordReset: true` and keys outside the kit's switches are left as
 * written. Running it again on its own output changes nothing (`changed: false`).
 *
 * @example
 * writeKitSource(source, kitFeatures('basic'), 'basic') // { ok: true, source: '…', changed: true }
 */
export function writeKitSource(
  source: string,
  features: Readonly<Record<KitFeature, boolean>>,
  kit: AuthKitName,
): KitSourceEdit {
  try {
    const object = configObject(source)
    if ('reason' in object) return { ok: false, reason: object.reason }
    const eol = source.includes('\r\n') ? '\r\n' : '\n'
    const block = object.features
    let edited: string
    if (block === undefined) {
      const first = nextToken(source, object.open + 1)
      const propertyIndent =
        first < object.close ? indentAt(source, first) : `${indentAt(source, object.open)}  `
      const lines = [
        `${propertyIndent}features: {`,
        `${propertyIndent}  ${kitMarker(kit)}`,
        ...KIT_FEATURE_KEYS.map((k) => `${propertyIndent}  ${k}: ${features[k]},`),
        `${propertyIndent}},`,
      ]
      edited = apply(source, [
        { start: object.open + 1, end: object.open + 1, text: `${eol}${lines.join(eol)}` },
      ])
    } else {
      const singleLine = !source.slice(block.open, block.close).includes('\n')
      const closeIndent = indentAt(source, block.close)
      const firstEntry = nextToken(source, block.open + 1)
      const entryIndent =
        !singleLine && firstEntry < block.close
          ? indentAt(source, firstEntry)
          : `${indentAt(source, block.open)}  `
      if (singleLine) {
        // `features: { twoFactor: true }` on one line: rewritten as a block (no comments to keep;
        // a block comment on that line is refused rather than dropped).
        if (/\/[*/]/.test(source.slice(block.open, block.close)))
          return { ok: false, reason: '`features` is on one line with a comment' }
        const kept = [...block.values.keys()].filter(
          (k) => !(KIT_FEATURE_KEYS as readonly string[]).includes(k),
        )
        const lines = [
          `${entryIndent}${kitMarker(kit)}`,
          ...kept.map((k) => `${entryIndent}${k}: ${block.values.get(k)?.value === true},`),
          ...KIT_FEATURE_KEYS.map((k) => `${entryIndent}${k}: ${features[k]},`),
        ]
        edited = apply(source, [
          {
            start: block.open,
            end: block.close + 1,
            text: `{${eol}${lines.join(eol)}${eol}${closeIndent}}`,
          },
        ])
      } else {
        const splices: Splice[] = []
        for (const key of KIT_FEATURE_KEYS) {
          const span = block.values.get(key)
          if (span !== undefined && span.value !== features[key])
            splices.push({ start: span.start, end: span.end, text: String(features[key]) })
        }
        const missing = KIT_FEATURE_KEYS.filter((k) => !block.values.has(k))
        if (missing.length > 0) {
          if (block.last !== undefined && !block.last.comma)
            splices.push({ start: block.last.end, end: block.last.end, text: ',' })
          // Before the closing brace's line, so the brace keeps its own indentation.
          const lineStart = source.lastIndexOf('\n', block.close - 1) + 1
          const insertAt =
            source.slice(lineStart, block.close).trim() === '' ? lineStart : block.close
          const text = missing.map((k) => `${entryIndent}${k}: ${features[k]},${eol}`).join('')
          splices.push({
            start: insertAt,
            end: insertAt,
            text: insertAt === lineStart ? text : `${eol}${text}${closeIndent}`,
          })
        }
        const line = kitMarker(kit)
        if (block.marker === undefined) {
          // An entry on the brace's own line moves to the next line: the marker is a line
          // comment and would otherwise swallow it.
          const lineEnd = source.indexOf('\n', block.open)
          const rest = source.slice(block.open + 1, lineEnd === -1 ? source.length : lineEnd)
          splices.push({
            start: block.open + 1,
            end: block.open + 1,
            text: `${eol}${entryIndent}${line}${rest.trim() === '' ? '' : `${eol}${entryIndent}`}`,
          })
        } else if (source.slice(block.marker.start, block.marker.end).trimEnd() !== line) {
          splices.push({ start: block.marker.start, end: block.marker.end, text: line })
        }
        edited = apply(source, splices)
      }
    }
    // Check, don't assume: the edited source must read back as exactly what was asked.
    const check = readKitSource(edited)
    if (!check.ok || check.kit !== kit)
      return { ok: false, reason: 'the edited file did not read back as expected' }
    for (const key of KIT_FEATURE_KEYS)
      if (check.features[key] !== features[key])
        return { ok: false, reason: 'the edited file did not read back as expected' }
    // Entries that are not kit switches must survive exactly as they were.
    const before = readKitSource(source)
    const kitKeys: ReadonlySet<string> = new Set(KIT_FEATURE_KEYS)
    if (before.ok) {
      const others = (f: Readonly<Record<string, boolean>>) =>
        JSON.stringify(
          Object.entries(f)
            .filter(([k]) => !kitKeys.has(k))
            .sort(),
        )
      if (others(before.features) !== others(check.features))
        return { ok: false, reason: 'the edited file did not keep its other entries' }
    }
    return { ok: true, source: edited, changed: edited !== source }
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : 'unreadable source' }
  }
}

/**
 * The `features` block to paste by hand when the file cannot be edited safely.
 *
 * @example
 * featuresBlock(kitFeatures('api'), 'api') // 'features: {\n  // Auth kit: api. …\n  password: true,\n  …\n},'
 */
export function featuresBlock(
  features: Readonly<Record<KitFeature, boolean>>,
  kit: AuthKitName,
): string {
  return [
    'features: {',
    `  ${kitMarker(kit)}`,
    ...KIT_FEATURE_KEYS.map((k) => `  ${k}: ${features[k]},`),
    '},',
  ].join('\n')
}
