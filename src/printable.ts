/**
 * Stored values made safe to print in a terminal (`auth:token:list`, `auth:recover`).
 *
 * Why: names, emails and token names come from users or other clients. Printed as stored, an
 * ANSI escape sequence could rewrite the operator's screen, and a bidirectional override
 * (U+202E) could make one address read as another, so an operator resets the wrong account.
 * Every C0 and C1 control character, every bidirectional control (embeddings, overrides,
 * isolates and the LRM/RLM/ALM marks) becomes `?`. Plain text, accents and other scripts stay.
 *
 * @module
 */

// biome-ignore lint/suspicious/noControlCharactersInRegex: the point is to replace them.
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g

/**
 * `text` with control and bidirectional-control characters replaced by `?`.
 *
 * @example
 * printable('ada\u202Emoc.evil@x') // 'ada?moc.evil@x'
 */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, '?')
}
