/**
 * Stored values made safe to print in a terminal (`auth:token:list`, `auth:recover`).
 *
 * Why: names, emails and token names come from users or other clients. Printed as stored, an
 * ANSI escape sequence could rewrite the operator's screen, and a bidirectional override
 * (U+202E) could make one address read as another, so an operator resets the wrong account.
 * Every control character (C0, C1), every format character (bidirectional embeddings, overrides,
 * isolates and marks, zero-width characters, the soft hyphen, tag characters) and the line and
 * paragraph separators become `?`. Plain text, accents and other scripts stay.
 *
 * @module
 */

const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu

/**
 * `text` with control and bidirectional-control characters replaced by `?`.
 *
 * @example
 * printable('ada\u202Emoc.evil@x') // 'ada?moc.evil@x'
 */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, '?')
}
