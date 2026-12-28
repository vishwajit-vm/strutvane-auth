/**
 * Which of a project's `.env` files define a variable: the check behind `--password-env`.
 *
 * Why: `--password-env <NAME>` exists so a new password reaches a command through the
 * environment of that one run (a secret manager, a CI secret), never a file or argv. But the CLI
 * and the admin API load the project's `.env` (and `.env.<env>`) into `process.env`, so a NAME
 * that a `.env` file also defines may hand the command whatever that file holds: a password
 * sitting in a file next to the app, readable by anything that can read the app's config. From
 * inside the process the two sources can't be told apart once loaded, so the command refuses a
 * NAME that any `.env` file defines, before it reads the value.
 *
 * What counts: every file in the project root named `.env` or starting with `.env.` (`.env.local`,
 * `.env.production`, `.env.example`, …), parsed with Node's own `util.parseEnv` (the format
 * `process.loadEnvFile` reads). A definition with an empty value counts too: which value wins
 * then depends on load order, and a password must not depend on that. Only key names are
 * looked at; no value is kept or returned.
 *
 * Matching leans wide (a false refusal only asks for another name; a miss hands over a file's
 * value): file names are compared case-insensitively (`.ENV` is the same file on Windows and
 * macOS), a UTF-8 byte order mark is dropped before parsing (Windows editors write one, and the
 * framework's loader drops it too), and on Windows, where `process.env` ignores case, variable
 * names are compared case-insensitively as well.
 *
 * A file that can't be read (permissions) is skipped: this process could not have loaded a value
 * from it either. A file that is not a regular file (a directory, a socket) is skipped.
 *
 * @module
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { parseEnv } from 'node:util'

/** Whether `file` is a `.env` file the CLI or an app might load (`.env`, `.env.*`, any case). */
const isEnvFile = (file: string): boolean => {
  const lower = file.toLowerCase()
  return lower === '.env' || lower.startsWith('.env.')
}

/** Options for {@link envFilesDefining}. */
export interface EnvFilesOptions {
  /** Compare variable names ignoring case. Default: on Windows (its environment ignores case). */
  readonly ignoreKeyCase?: boolean
}

/**
 * The `.env` files in `root` that define `name`, sorted (empty when none does, or `root` can't be
 * listed).
 *
 * @example
 * envFilesDefining('/srv/acme', 'ADMIN_PASSWORD') // ['.env']
 */
export function envFilesDefining(
  root: string,
  name: string,
  options: EnvFilesOptions = {},
): readonly string[] {
  const ignoreCase = options.ignoreKeyCase ?? process.platform === 'win32'
  const wanted = ignoreCase ? name.toUpperCase() : name
  const defines = (keys: readonly string[]): boolean =>
    keys.some((key) => (ignoreCase ? key.toUpperCase() : key) === wanted)
  let files: string[]
  try {
    files = readdirSync(root).filter(isEnvFile).sort()
  } catch {
    return []
  }
  const found: string[] = []
  for (const file of files) {
    const path = join(root, file)
    let text: string
    try {
      if (!statSync(path).isFile()) continue
      text = readFileSync(path, 'utf8')
    } catch {
      continue
    }
    if (defines(Object.keys(parseEnv(text.replace(/^\uFEFF/, ''))))) found.push(file)
  }
  return Object.freeze(found)
}
