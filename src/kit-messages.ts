/**
 * The English catalog for `node strut auth:kit` and `install:auth --kit` (RFC-0030).
 *
 * Messages are looked up by a stable key and filled with named values, never written inline
 * (RFC-0003). The only values filled in are kit and switch names, file paths and counts: never an
 * email, a secret or an id.
 *
 * @module
 */
import { fillMessage } from './command-messages.ts'

/** A message key of {@link KIT_COMMAND_MESSAGES}: stable, lowercase snake_case. */
export type KitCommandMessage =
  | 'usage'
  | 'no_config'
  | 'better_auth'
  | 'status_recorded'
  | 'status_matches'
  | 'status_custom'
  | 'status_unrecorded'
  | 'status_matching'
  | 'status_none'
  | 'switch_line'
  | 'teams_tenancy'
  | 'top_registration'
  | 'unreadable'
  | 'not_loaded'
  | 'changed_meanwhile'
  | 'already'
  | 'plan_header'
  | 'plan_on'
  | 'plan_off'
  | 'plan_kept'
  | 'impact_unavailable'
  | 'impact_teams'
  | 'impact_stranded'
  | 'impact_two_factor'
  | 'impact_passkeys'
  | 'impact_tokens'
  | 'impact_none'
  | 'target'
  | 'not_notified'
  | 'kept_data'
  | 'purge_two_factor'
  | 'purge_passkeys'
  | 'pretend'
  | 'confirm_needed'
  | 'confirm_prompt'
  | 'confirm_mismatch'
  | 'revoked'
  | 'written'
  | 'migrate'
  | 'passkeys_derived'
  | 'screens_changed'
  | 'restart'
  | 'restart_sweep'
  | 'config_created_kit'

/** The messages of {@link kitMessage}. */
export const KIT_COMMAND_MESSAGES: Readonly<Record<KitCommandMessage, string>> = Object.freeze({
  usage:
    'Unknown auth kit "{kit}". Choose one of: {kits}. Run node strut auth:kit with no kit to see the current one.',
  no_config:
    'This app has no config/auth.ts, so sign-in is not installed. Run: node strut install:auth --kit {kit}',
  better_auth:
    "Auth kits need the native identity engine; this app uses the deprecated Better Auth adapter (identity: 'better-auth'). Move to the native engine first (ADR-0023). Nothing was changed.",
  status_recorded: 'Auth kit: {kit} (recorded in config/auth.ts).',
  status_matches: 'The switches match the {kit} kit.',
  status_custom: 'Custom: these switches differ from the {kit} kit: {keys}.',
  status_unrecorded: 'No auth kit is recorded in config/auth.ts.',
  status_matching: 'The switches match: {kits}.',
  status_none: 'The switches match no kit (a Custom setup).',
  switch_line: '  {key}: {value}',
  teams_tenancy:
    'Teams stay on whatever this file says: config/tenancy.ts turns tenancy on, and teams follow it.',
  top_registration:
    'config/auth.ts also has a top-level `registration: true`, which keeps public sign-up open. Remove it (the kit sets features.registration), then run this again. Nothing was changed.',
  unreadable:
    'config/auth.ts cannot be edited safely ({reason}). Put this block in its default export by hand, then run node strut auth:kit {kit} again:',
  not_loaded:
    "config/auth.ts does not load as the plain object it reads as (features.{key} differs: a later spread, a second features key or code the editor can't follow), so it can't be edited safely. Nothing was changed.",
  changed_meanwhile:
    'config/auth.ts changed while this command was waiting, so it was not overwritten. Run node strut auth:kit {kit} again.',
  already: 'Already on the {kit} kit. Nothing to change.',
  plan_header: 'Switching to the {kit} kit:',
  plan_on: '  on:   {keys}',
  plan_off: '  off:  {keys}',
  plan_kept: '  kept: {keys} (you changed these from the {from} kit; --reset-custom resets them)',
  impact_unavailable:
    "This app's identity store cannot count what turning these features off would affect, so the downgrade is refused. Nothing was changed.",
  impact_teams:
    '{teams} team(s) with {members} member(s) exist. Turning teams off would widen what every role sees, so this is refused (no override). Move or delete the team data first. Nothing was changed.',
  impact_stranded:
    '{count} account(s) would have no way to sign in after this switch (they sign in only with what turns off). Give each a password first (node strut auth:user:password <email>), then run this again. Nothing was changed.',
  impact_two_factor:
    '{count} account(s) use an authenticator app. They will sign in with their password only; their secrets and recovery codes are kept, so switching back restores the second factor.',
  impact_passkeys:
    '{count} account(s) have passkeys. They are kept, unused, until passkeys are on again.',
  impact_tokens:
    '{count} live API token(s) will be revoked. They are credentials, not user data: left in place they would work again the day API tokens are turned back on.',
  impact_none: 'Nothing stored is affected.',
  target: 'Database: {database} (APP_ENV={environment})',
  not_notified: "The app's listeners did not get the token revocations ({reason}).",
  kept_data:
    'Nothing is deleted from the database. For one account, node strut auth:recover --email <email> --reset-2fa removes its two-factor and passkeys through the app (events, audit record, mail). To remove everything that stays stored, do it yourself after a backup (no events, no audit record):',
  purge_two_factor:
    '  two-factor: UPDATE users SET two_factor_secret = NULL, two_factor_confirmed_at = NULL, two_factor_last_step = NULL; DELETE FROM two_factor_recovery_codes;',
  purge_passkeys: '  passkeys:   DELETE FROM passkeys;',
  pretend: '--pretend: nothing was changed.',
  confirm_needed:
    'This switch turns features off. Read the plan above, then run it again with --confirm (or in a terminal, where you are asked). Nothing was changed.',
  confirm_prompt: 'Type "{kit}" to confirm: ',
  confirm_mismatch: 'Not confirmed. Nothing was changed.',
  revoked: 'Revoked {count} API token(s).',
  written: 'Wrote the {kit} kit to config/auth.ts.',
  migrate: 'Run: node strut migrate',
  passkeys_derived:
    'Passkeys use APP_URL as the relying party ("{rpId}"). A passkey works only for the relying party it was made for, so pin it in production (changing APP_URL later would stop every passkey): add a `passkeys: { rpId, rpName, origins }` block to config/auth.ts.',
  screens_changed:
    'Sign-in screens are now {state}: @strutvane/ui reads this from GET /api/auth/features when it starts.',
  restart: 'Restart the app to apply it.',
  restart_sweep:
    'Restart the app to apply it, then run node strut auth:kit {kit} again: it revokes any API token created before the restart.',
  config_created_kit: 'Created config/auth.ts with the {kit} kit.',
})

/**
 * The message for `key`, filled with `values`.
 *
 * @example
 * kitMessage('already', { kit: 'full' }) // 'Already on the full kit. Nothing to change.'
 */
export function kitMessage(
  key: KitCommandMessage,
  values: Readonly<Record<string, string | number>> = {},
): string {
  return fillMessage(KIT_COMMAND_MESSAGES[key], values)
}
