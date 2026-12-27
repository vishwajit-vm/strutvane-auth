/**
 * The English catalog for `node strut auth:user:password`, `node strut auth:user:create`,
 * `node strut auth:token:*`, the admin API's password setter, account and token creation, and the
 * refusal the team commands (`tenant:create`, `tenant:member:add`) give in an app with teams off.
 *
 * Why a catalog: messages are looked up by a stable key and filled with named values, never
 * written inline (RFC-0003), so a later translation or the framework's catalogs can replace the
 * text without touching the code, and tests can match on the keys' text. Every message says what
 * happened and how to fix it, and none ever contains a password or a token: the only values filled
 * in are an email address, an environment variable's NAME, ids, names, lengths and counts.
 *
 * @module
 */

/** A message key of {@link PASSWORD_COMMAND_MESSAGES}: stable, lowercase snake_case. */
export type PasswordCommandMessage =
  | 'usage'
  | 'source_missing'
  | 'env_empty'
  | 'prompt_password'
  | 'prompt_repeat'
  | 'prompt_empty'
  | 'prompt_mismatch'
  | 'prompt_aborted'
  | 'not_found'
  | 'required'
  | 'too_short'
  | 'too_long'
  | 'compromised'
  | 'check_unavailable'
  | 'invalid'
  | 'native_only'
  | 'done'
  | 'field_invalid'
  | 'create_usage'
  | 'create_prompt_password'
  | 'create_taken'
  | 'create_unknown_role'
  | 'create_native_only'
  | 'create_done'
  | 'create_unverified'
  | 'create_no_role'
  | 'teams_off'
  | 'create_no_team'
  | 'token_usage'
  | 'token_list_usage'
  | 'token_revoke_usage'
  | 'tokens_off'
  | 'token_native_only'
  | 'token_invalid_name'
  | 'token_invalid_abilities'
  | 'token_invalid_expiry'
  | 'token_done'
  | 'token_once'
  | 'token_team_hint'
  | 'token_team_bound'
  | 'token_team_teams_off'
  | 'token_team_not_member'
  | 'token_team_migration'
  | 'token_none'
  | 'token_not_found'
  | 'token_revoked'

/** Every message of the password commands, keyed by a stable, lowercase snake_case code. */
export const PASSWORD_COMMAND_MESSAGES: Readonly<Record<PasswordCommandMessage, string>> =
  Object.freeze({
    usage:
      'Usage: node strut auth:user:password <email> [--password-env <VAR>]. Without --password-env you are asked for the password in the terminal.',
    source_missing:
      'No password given, and there is no terminal to ask for one. Put the password in an environment variable and pass its NAME: --password-env <VAR> (the password itself is never accepted as a flag). Nothing was changed.',
    env_empty: 'Environment variable {name} is empty or not set. Nothing was changed.',
    prompt_password: 'New password for {email}: ',
    prompt_repeat: 'Repeat the password: ',
    prompt_empty: 'No password entered. Nothing was changed.',
    prompt_mismatch: 'The two passwords do not match. Nothing was changed; run the command again.',
    prompt_aborted: 'Cancelled. Nothing was changed.',
    not_found:
      'No account has the email {email}. Nothing was changed. Create one with: node strut auth:user:create --email {email}',
    required: 'A password is required. Nothing was changed.',
    too_short: 'The password must be at least {min} characters. Nothing was changed.',
    too_long: 'The password must be at most {max} characters. Nothing was changed.',
    compromised: 'This password is a common or breached one; choose another. Nothing was changed.',
    check_unavailable:
      'The breached-password check is unavailable right now, so the password was refused (fail closed). Try again later. Nothing was changed.',
    invalid: 'The password was refused by the password rules. Nothing was changed.',
    native_only:
      'Setting a password from the command line needs the native identity engine. With the deprecated Better Auth identity (identity: "better-auth" in config/auth.ts), use its password reset instead.',
    field_invalid: 'The {field} is not valid. Nothing was changed.',
    create_usage:
      'Usage: node strut auth:user:create --email <email> [--name <name>] [--role <role>] [--verified] [--password-env <VAR>]. Without --password-env you are asked for the password in the terminal; --name defaults to the part of the email before the @.',
    create_prompt_password: 'Password for the new account {email}: ',
    create_taken:
      '{email} already has an account. Nothing was changed. To set its password: node strut auth:user:password {email}',
    create_unknown_role:
      'Unknown role: {role}. The roles of this app (config/auth.ts) are: {roles}. Nothing was changed.',
    create_native_only:
      'Giving a role or marking the email as confirmed from the command line needs the native identity engine. With the deprecated Better Auth identity (identity: "better-auth" in config/auth.ts), leave out --role and --verified.',
    create_done: 'Created {email} ({id}). Roles: {roles}.',
    create_unverified:
      'Email verification is on, so {email} must confirm the address before signing in. Pass --verified to mark it confirmed now (only when you know the address is theirs).',
    create_no_role:
      'No role given, so {email} can sign in but every action is denied until a policy or a role allows it. Give one with --role (this app has: {roles}).',
    teams_off:
      'node strut {command} manages teams, and teams are off in this app. To turn them on, set features.teams to true in config/auth.ts and enabled to true in config/tenancy.ts, then run node strut migrate. Nothing was changed.',
    create_no_team:
      '{email} is in no team yet, so it reaches no team data. Invite the address from a team (POST /api/auth/teams/<team>/invitations), or add it now: node strut tenant:member:add --tenant <slug> --email {email} --role <role>.',
    token_usage:
      'Usage: node strut auth:token:create <email> --name <name> [--ability <pattern>]... [--expires-in-days <days>]. The token is printed once; store it in a secret manager.',
    token_list_usage: 'Usage: node strut auth:token:list <email>',
    token_revoke_usage: 'Usage: node strut auth:token:revoke <email> <token-id>',
    tokens_off:
      'API tokens are off in this app. Set features.apiTokens to true in config/auth.ts (and run node strut auth:migration then node strut migrate if the token table is missing). Nothing was changed.',
    token_native_only:
      'API tokens from the command line need the native identity engine (the deprecated Better Auth identity has no personal access tokens).',
    token_invalid_name: 'The token name must be 1 to 100 characters. Nothing was changed.',
    token_invalid_abilities:
      'Each --ability must be a pattern this app allows (tokens.abilities in config/auth.ts: {allowed}), such as invoice.view or invoice.*. Nothing was changed.',
    token_invalid_expiry:
      '--expires-in-days must be a whole number from 1 to {max}. Nothing was changed.',
    token_done:
      'Created token "{name}" ({id}) for {email}. Abilities: {abilities}. Expires: {expires}.',
    token_once:
      'This is the only time the token is shown. Send it as: Authorization: Bearer <token>',
    token_team_hint:
      "This token reaches no team data. To call a team's API, create one bound to that team: node strut auth:token:create {email} --name <name> --team <slug>.",
    token_team_bound:
      'Bound to team {team} ({id}): it acts in that team only (X-Tenant-Id is optional; any other team is refused), and only while {email} is a member.',
    token_team_teams_off:
      '--team needs teams, and teams are off in this app (features.teams in config/auth.ts and enabled in config/tenancy.ts). Nothing was changed.',
    token_team_not_member:
      '{email} is not a member of a team "{team}". Add the account first (node strut tenant:member:add --tenant {team} --email {email} --role <role>), or check the slug. Nothing was changed.',
    token_team_migration:
      "Binding a token to a team needs auth's 0.5.3 migration. Run node strut auth:migration, then node strut migrate, and try again. Nothing was changed.",
    token_none: '{email} has no API tokens.',
    token_not_found: '{email} has no token with the id {id}. Nothing was changed.',
    token_revoked: 'Revoked token {id} of {email}. It stops working at once.',
    done: 'Password set for {email}. Signed out {sessions} session(s) and revoked {tokens} personal access token(s). Sign in with the new password.',
  })

/**
 * The message for `key`, with each `{name}` replaced by `values.name` (missing values stay as
 * written, so a forgotten value is visible instead of silently empty).
 *
 * @example
 * passwordMessage('too_short', { min: 12 }) // 'The password must be at least 12 characters. …'
 */
export function passwordMessage(
  key: PasswordCommandMessage,
  values: Readonly<Record<string, string | number>> = {},
): string {
  return fillMessage(PASSWORD_COMMAND_MESSAGES[key], values)
}

/**
 * Fill a catalog message: each `{name}` becomes `values.name`; a missing value stays as written,
 * so a forgotten value is visible instead of silently empty. Shared by every command catalog.
 *
 * @example
 * fillMessage('Hello {who}', { who: 'Ada' }) // 'Hello Ada'
 */
export function fillMessage(
  template: string,
  values: Readonly<Record<string, string | number>> = {},
): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.hasOwn(values, name) ? String(values[name]) : whole,
  )
}
