/**
 * `node strut auth:kit [kit]`: show the app's auth kit, or switch to another (RFC-0030 §2).
 *
 * - **No kit given:** a status report, doctor-style: the kit recorded in `config/auth.ts`, whether
 *   the switches still match it (or which kits they match), every switch, and what overrides the
 *   file (tenancy forcing teams on, a top-level `registration`). Read-only, no database.
 * - **A kit given:** plans the switch ({@link planKitSwitch}) and applies it:
 *   - **upgrade** (switches only go on): writes the switches, copies any missing auth migration
 *     (`copyAuthMigrations`, idempotent) and says to run `node strut migrate`;
 *   - **downgrade** (any switch goes off): fail closed. It counts what is affected from the
 *     database first, refuses outright when teams exist or when any account would be left with
 *     no way to sign in, shows the plan, and needs a typed confirmation in a terminal or
 *     `--confirm` outside one. On confirm it revokes API tokens if `apiTokens` goes off (before
 *     writing the switch, so a failure never leaves a revivable token behind), then writes.
 *     Nothing else is ever deleted: it lists what stays stored and the statements that would
 *     remove it, for you to run after a backup;
 *   - **same kit:** nothing changes (exit 0), however often it runs.
 * - `--pretend` shows the plan and changes nothing; `--reset-custom` also resets switches you
 *   changed away from the kit you started from (otherwise they are kept and listed).
 *
 * Only the `features` object of `config/auth.ts` is edited (see kit-source.ts), with a marker
 * comment naming the kit; auth never reads that name to decide anything. A file it can't edit
 * safely is left alone and the block to paste is printed (exit 3), like `install:auth`'s manual
 * provider step. The file is replaced atomically (written beside it, then renamed).
 *
 * Exit codes: 0 done or nothing to do, 2 unknown kit, 3 refused or needs confirmation, 5 the
 * database is unreachable, 130 the confirmation prompt was cancelled.
 *
 * @module
 */
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { type IdentityAdmin, loadAuthProject, openIdentityAdmin } from './admin.ts'
import {
  ALLOW_ROOT_FLAG,
  type AuthCommand,
  type AuthCommandContext,
  processTerminal,
  refuseRoot,
} from './command-support.ts'
import type { AuthConfig } from './config.ts'
import type { WaysIn } from './engine/ports/store.ts'
import { canPromptHidden, type PromptTerminal, readVisible } from './hidden-prompt.ts'
import { bootAppPorts, type CommandPorts } from './identity/app-ports.ts'
import { resolveFeatures, resolveScreens } from './identity/engine-config.ts'
import { kitMessage } from './kit-messages.ts'
import { featuresBlock, readKitSource, writeKitSource } from './kit-source.ts'
import {
  AUTH_KIT_NAMES,
  AUTH_KITS,
  type AuthKitName,
  isAuthKitName,
  KIT_FEATURE_KEYS,
  type KitFeature,
  type KitFeatures,
  kitsMatching,
  planKitSwitch,
} from './kits.ts'
import { copyAuthMigrations } from './migrations.ts'
import { tenancyOn, tenancySettings } from './tenancy-settings.ts'

/** The switches whose downgrade needs counts from the database. */
const COUNTED: ReadonlySet<KitFeature> = new Set([
  'password',
  'emailLink',
  'passkeys',
  'twoFactor',
  'apiTokens',
  'teams',
])

/** A command result, in the CLI's shape. */
type Outcome = { readonly exitCode?: number; readonly data?: unknown } | undefined

/**
 * The switches `config/auth.ts` sets, as written: the engine's own defaults for keys it leaves
 * out, but without what overrides the file (tenancy, a top-level `registration`), which the
 * status reports separately.
 *
 * @example
 * writtenFeatures({ features: { twoFactor: true } }).twoFactor // true
 */
export function writtenFeatures(cfg: AuthConfig): KitFeatures {
  const engine = resolveFeatures({ ...cfg, registration: undefined }, { tenancy: false })
  return Object.freeze({ ...engine, screens: resolveScreens(cfg) })
}

/** The ways in that count before or after a switch. */
const ways = (f: KitFeatures): WaysIn => ({
  password: f.password,
  passkeys: f.passkeys,
  emailLink: f.emailLink,
})

/** Replace a file atomically: write beside it, then rename over it (never a half-written file). */
function replaceFile(file: string, content: string): void {
  const temp = `${file}.${randomBytes(6).toString('hex')}.tmp`
  try {
    writeFileSync(temp, content, { flag: 'wx' })
    renameSync(temp, file)
  } finally {
    rmSync(temp, { force: true })
  }
}

/** The status report (no kit given). */
function status(
  ctx: AuthCommandContext,
  current: KitFeatures,
  recorded: AuthKitName | undefined,
  overrides: { readonly tenancy: boolean; readonly topRegistration: boolean },
): Outcome {
  const matching = kitsMatching(current)
  let custom: KitFeature[] = []
  if (recorded !== undefined) {
    ctx.out.info(kitMessage('status_recorded', { kit: recorded }))
    custom = matching.includes(recorded)
      ? []
      : KIT_FEATURE_KEYS.filter((k) => {
          const how = AUTH_KITS[recorded].switches[k]
          return (how === 'on' && !current[k]) || (how === 'off' && current[k])
        })
    if (custom.length === 0) ctx.out.success(kitMessage('status_matches', { kit: recorded }))
    else ctx.out.warn(kitMessage('status_custom', { kit: recorded, keys: custom.join(', ') }))
  } else {
    ctx.out.info(kitMessage('status_unrecorded'))
    if (matching.length > 0)
      ctx.out.info(kitMessage('status_matching', { kits: matching.join(', ') }))
    else ctx.out.info(kitMessage('status_none'))
  }
  for (const key of KIT_FEATURE_KEYS)
    ctx.out.line(kitMessage('switch_line', { key, value: current[key] ? 'on' : 'off' }))
  if (overrides.tenancy && !current.teams) ctx.out.info(kitMessage('teams_tenancy'))
  if (overrides.topRegistration && !current.registration)
    ctx.out.warn(kitMessage('top_registration'))
  return {
    data: {
      kit: recorded ?? null,
      matching,
      custom,
      features: current,
      teamsForcedByTenancy: overrides.tenancy,
      topLevelRegistration: overrides.topRegistration,
    },
  }
}

/** Ask for the kit name in a terminal; `true` when typed exactly. */
async function confirmed(
  ctx: AuthCommandContext,
  kit: AuthKitName,
  terminal: () => PromptTerminal,
): Promise<boolean | 'no-terminal'> {
  if (ctx.flags['confirm'] === true) return true
  if (ctx.globals?.interactive === false) return 'no-terminal'
  const io = terminal()
  if (!canPromptHidden(io.input)) return 'no-terminal'
  const answer = await readVisible(kitMessage('confirm_prompt', { kit }), io)
  return answer.trim() === kit
}

/**
 * Build `auth:kit`. A factory, like the password commands, so tests can hand it a fake terminal.
 *
 * @example
 * ```ts
 * const command = createKitCommand(() => ({ input: fakeStdin, output: fakeStderr }))
 * await command.run(ctx)
 * ```
 */
export function createKitCommand(
  terminal: () => PromptTerminal = processTerminal,
  appPortsFor: (root: string) => Promise<CommandPorts> = bootAppPorts,
): AuthCommand {
  return {
    name: 'auth:kit',
    description: 'Show the auth kit, or switch to another (api, headless, basic, full)',
    details:
      'Kits are presets of the sign-in features in config/auth.ts: api (Sanctum: tokens and SPA sessions), headless (Fortify: every backend route, no screens), basic (Breeze: sign-in, reset, email verification, optional sign-up) and full (Jetstream: adds two-factor, passkeys, API tokens, browser sessions, optional teams). With no kit it shows the current one. Switching up writes the switches and copies any missing migration. Switching down counts what is affected first, refuses when teams exist or an account would lose its only way in, revokes API tokens when they turn off, never deletes other data, and needs --confirm (or a typed confirmation in a terminal). --pretend shows the plan only. As root it refuses unless --allow-root (files it writes would belong to root). Exit codes: 2 unknown kit, 3 refused or not confirmed, 5 database unreachable, 130 cancelled.',
    args: { kit: { description: `One of: ${AUTH_KIT_NAMES.join(', ')} (omit to show)` } },
    flags: {
      pretend: { type: 'boolean', description: 'Show what would change; change nothing' },
      confirm: {
        type: 'boolean',
        description: 'Confirm a downgrade without a prompt (read --pretend first)',
      },
      'reset-custom': {
        type: 'boolean',
        description: 'Also reset switches you changed away from the kit you started from',
      },
      ...ALLOW_ROOT_FLAG,
    },
    examples: [
      'node strut auth:kit',
      'node strut auth:kit full',
      'node strut auth:kit basic --pretend',
      'node strut auth:kit basic --confirm',
    ],
    async run(ctx) {
      // It opens the app's database on a downgrade: the same root rule as the other commands.
      const asRoot = refuseRoot(ctx, 'auth:kit')
      if (asRoot) return asRoot
      const root = ctx.requireProject().root
      const requested = ctx.args?.['kit']
      if (requested !== undefined && !isAuthKitName(requested)) {
        ctx.out.warn(
          kitMessage('usage', { kit: String(requested), kits: AUTH_KIT_NAMES.join(', ') }),
        )
        return { exitCode: 2 }
      }
      const file = join(root, 'config', 'auth.ts')
      if (!existsSync(file)) {
        ctx.out.warn(kitMessage('no_config', { kit: requested ?? 'full' }))
        return { exitCode: 3 }
      }
      const project = await loadAuthProject(root)
      const cfg = project.auth
      const tenancy = tenancyOn(await tenancySettings(undefined, root))
      const source = readFileSync(file, 'utf8')
      const read = readKitSource(source)
      const current = writtenFeatures(cfg)
      const recorded = read.ok ? read.kit : undefined
      const topRegistration = cfg.registration === true
      if (requested === undefined)
        return status(ctx, current, recorded, { tenancy, topRegistration })
      if (cfg.identity === 'better-auth') {
        ctx.out.warn(kitMessage('better_auth'))
        return { exitCode: 3 }
      }
      const plan = planKitSwitch(current, requested, {
        from: recorded,
        resetCustom: ctx.flags['reset-custom'] === true,
      })
      const manual = (reason: string): Outcome => {
        ctx.out.warn(kitMessage('unreadable', { reason, kit: requested }))
        for (const line of featuresBlock(plan.features, requested).split('\n'))
          ctx.out.line(`    ${line}`)
        return { exitCode: 3, data: { kit: requested, manual: true } }
      }
      if (!read.ok) return manual(read.reason)
      // The literal edited must be the one that runs: a later spread, a second `features` key, a
      // getter, or text the scanner misread would make the edit (and the status) a lie. Every
      // switch must load exactly as the text reads, or nothing is written.
      const loaded = (cfg.features ?? {}) as Readonly<Record<string, unknown>>
      const mismatch = KIT_FEATURE_KEYS.find((key) => loaded[key] !== read.features[key])
      if (mismatch !== undefined) {
        ctx.out.warn(kitMessage('not_loaded', { key: mismatch }))
        return { exitCode: 3 }
      }
      if (topRegistration && !plan.features.registration) {
        ctx.out.warn(kitMessage('top_registration'))
        return { exitCode: 3 }
      }
      const edit = writeKitSource(source, plan.features, requested)
      if (!edit.ok) return manual(edit.reason)
      const already = {
        data: { kit: requested, changed: false, enabled: [], disabled: [], kept: [] },
      }
      // With API tokens off, every run counts live tokens, so a run after the restart (or after
      // a hand edit to apiTokens: false) sweeps tokens made in between: they would revive the
      // day API tokens turn on again.
      const counts = plan.disabled.some((k) => COUNTED.has(k)) || !plan.features.apiTokens
      if (!edit.changed && !counts) {
        ctx.out.success(kitMessage('already', { kit: requested }))
        return already
      }
      if (!edit.changed) {
        const swept = await downgrade(ctx, root, cfg, current, plan, terminal, false, appPortsFor)
        if (swept.outcome !== undefined) return swept.outcome
        return { data: { ...already.data, revokedTokens: swept.revoked } }
      }
      ctx.out.info(kitMessage('plan_header', { kit: requested }))
      if (plan.enabled.length > 0)
        ctx.out.line(kitMessage('plan_on', { keys: plan.enabled.join(', ') }))
      if (plan.disabled.length > 0)
        ctx.out.line(kitMessage('plan_off', { keys: plan.disabled.join(', ') }))
      if (plan.kept.length > 0)
        ctx.out.line(
          kitMessage('plan_kept', { keys: plan.kept.join(', '), from: recorded ?? requested }),
        )
      if (tenancy && !plan.features.teams) ctx.out.info(kitMessage('teams_tenancy'))

      let revokedTokens = 0
      if (counts) {
        const result = await downgrade(ctx, root, cfg, current, plan, terminal, true, appPortsFor)
        if (result.outcome !== undefined) return result.outcome
        revokedTokens = result.revoked
      } else if (plan.disabled.length > 0) {
        ctx.out.info(kitMessage('impact_none'))
        if (ctx.flags['pretend'] === true) {
          ctx.out.info(kitMessage('pretend'))
          return { data: { kit: requested, changed: false, pretend: true } }
        }
        const ok = await confirmed(ctx, requested, terminal)
        if (ok !== true) {
          ctx.out.warn(kitMessage(ok === false ? 'confirm_mismatch' : 'confirm_needed'))
          return { exitCode: 3 }
        }
      } else if (ctx.flags['pretend'] === true) {
        ctx.out.info(kitMessage('pretend'))
        return { data: { kit: requested, changed: false, pretend: true } }
      }

      // A prompt can wait as long as the operator does: never overwrite an edit made meanwhile.
      if (readFileSync(file, 'utf8') !== source) {
        ctx.out.warn(kitMessage('changed_meanwhile', { kit: requested }))
        return { exitCode: 3, data: { kit: requested, changed: false, revokedTokens } }
      }
      replaceFile(file, edit.source)
      ctx.out.success(kitMessage('written', { kit: requested }))
      let migrations: readonly string[] = []
      if (plan.enabled.length > 0) {
        migrations = copyAuthMigrations(project.migrationsDirectory).copied
        const rel = (f: string) =>
          relative(root, join(project.migrationsDirectory, f)).replaceAll('\\', '/')
        for (const f of migrations) ctx.out.success(`Created ${rel(f)}`)
        if (migrations.length > 0) ctx.out.info(kitMessage('migrate'))
      }
      if (plan.enabled.includes('passkeys') && cfg.passkeys === undefined)
        ctx.out.info(kitMessage('passkeys_derived', { rpId: rpIdOf(project.appUrl) }))
      if (plan.enabled.includes('screens') || plan.disabled.includes('screens'))
        ctx.out.info(kitMessage('screens_changed', { state: plan.features.screens ? 'on' : 'off' }))
      ctx.out.info(
        kitMessage(plan.features.apiTokens ? 'restart' : 'restart_sweep', { kit: requested }),
      )
      return {
        data: {
          kit: requested,
          changed: true,
          enabled: plan.enabled,
          disabled: plan.disabled,
          kept: plan.kept,
          revokedTokens,
          migrations,
        },
      }
    },
  }
}

/** The relying party id passkeys get from `APP_URL` (shown so it can be pinned). */
const rpIdOf = (appUrl: string): string => {
  try {
    return new URL(appUrl).hostname
  } catch {
    return appUrl
  }
}

/**
 * The steps that need the database: count, refuse what must be refused, show the impact, stop on
 * `--pretend`, confirm, revoke tokens. `outcome` set means "stop with this". `changing` is false
 * for a run on the kit already written, which only sweeps live API tokens.
 */
async function downgrade(
  ctx: AuthCommandContext,
  root: string,
  cfg: AuthConfig,
  current: KitFeatures,
  plan: ReturnType<typeof planKitSwitch>,
  terminal: () => PromptTerminal,
  changing: boolean,
  appPortsFor: (root: string) => Promise<CommandPorts>,
): Promise<{ readonly outcome?: Outcome; readonly revoked: number }> {
  // Counts from a fresh in-memory store are all zero whatever the real database holds, which
  // would wave through a downgrade that strands accounts. So memory is accepted only when the
  // app asks for it (`session.driver: 'memory'`); otherwise openIdentityAdmin refuses and says
  // how to configure the database.
  // Tokens are revoked only when the target kit has API tokens off. Then the app is booted for its
  // event bus first, so every `token.revoked` reaches its listeners and audit sink, as a
  // revocation in the app would (best effort: a boot that fails is said, not fatal).
  const app = plan.features.apiTokens ? undefined : await appPortsFor(root)
  let idp: IdentityAdmin
  try {
    idp = await openIdentityAdmin({
      root,
      allowMemory: cfg.session?.driver === 'memory',
      ...(app?.ports ? { events: app.ports.events } : {}),
    })
  } catch (error) {
    await app?.close()
    throw error
  }
  try {
    const where = await idp.target()
    ctx.out.info(kitMessage('target', where))
    const impact = await idp.kitImpact({ before: ways(current), after: ways(plan.features) })
    if (impact === undefined) {
      ctx.out.warn(kitMessage('impact_unavailable'))
      return { outcome: { exitCode: 3 }, revoked: 0 }
    }
    if (!changing && impact.liveTokens === 0) {
      ctx.out.success(kitMessage('already', { kit: plan.target }))
      return {
        outcome: { data: { kit: plan.target, changed: false, revokedTokens: 0 } },
        revoked: 0,
      }
    }
    const off = new Set(plan.disabled)
    if (off.has('teams') && impact.teams > 0) {
      ctx.out.warn(kitMessage('impact_teams', { teams: impact.teams, members: impact.teamMembers }))
      return { outcome: { exitCode: 3, data: { impact } }, revoked: 0 }
    }
    if (impact.strandedUsers > 0) {
      ctx.out.warn(kitMessage('impact_stranded', { count: impact.strandedUsers }))
      return { outcome: { exitCode: 3, data: { impact } }, revoked: 0 }
    }
    const kept: string[] = []
    if (off.has('twoFactor') && impact.twoFactorUsers > 0) {
      ctx.out.warn(kitMessage('impact_two_factor', { count: impact.twoFactorUsers }))
      kept.push(kitMessage('purge_two_factor'))
    }
    if (off.has('passkeys') && impact.passkeyUsers > 0) {
      ctx.out.info(kitMessage('impact_passkeys', { count: impact.passkeyUsers }))
      kept.push(kitMessage('purge_passkeys'))
    }
    const revokes = !plan.features.apiTokens && impact.liveTokens > 0
    if (revokes) ctx.out.warn(kitMessage('impact_tokens', { count: impact.liveTokens }))
    if (kept.length > 0) {
      ctx.out.info(kitMessage('kept_data'))
      for (const line of kept) ctx.out.line(line)
    } else if (!revokes) ctx.out.info(kitMessage('impact_none'))
    if (ctx.flags['pretend'] === true) {
      ctx.out.info(kitMessage('pretend'))
      return {
        outcome: { data: { kit: plan.target, changed: false, pretend: true, impact } },
        revoked: 0,
      }
    }
    const ok = await confirmed(ctx, plan.target, terminal)
    if (ok !== true) {
      ctx.out.warn(kitMessage(ok === false ? 'confirm_mismatch' : 'confirm_needed'))
      return { outcome: { exitCode: 3, data: { impact } }, revoked: 0 }
    }
    // Revoke first, write the switch after: a failure in between leaves fewer live credentials,
    // never a switch turned off over tokens that would revive when it turns on again.
    if (revokes) {
      const revoked = await idp.revokeAllTokens()
      if (revoked === undefined) {
        ctx.out.warn(kitMessage('impact_unavailable'))
        return { outcome: { exitCode: 3 }, revoked: 0 }
      }
      if (revoked > 0) ctx.out.success(kitMessage('revoked', { count: revoked }))
      if (revoked > 0 && !app?.ports)
        ctx.out.info(kitMessage('not_notified', { reason: app?.reason ?? 'the app did not boot' }))
      return { revoked }
    }
    return { revoked: 0 }
  } finally {
    await idp.close()
    await app?.close()
  }
}
