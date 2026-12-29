/**
 * The English catalog for `node strut auth:user:password`, `node strut auth:user:create`,
 * `node strut auth:token:*`, `node strut auth:recover`, the admin API's password setter, account and token creation, and the
 * refusal the team commands (`tenant:create`, `tenant:member:add`) give in an app with teams off.
 *
 * Why a catalog: messages are looked up by a stable key and filled with named values, never
 * written inline (RFC-0003), so a later translation or the framework's catalogs can replace the
 * text without touching the code, and tests can match on the keys' text. Every message says what
 * happened and how to fix it, and none ever contains a password or a token: the only values filled
 * in are an email address, an environment variable's NAME, file names, ids, names, lengths and
 * counts.
 *
 * @module
 */

/** A message key of {@link PASSWORD_COMMAND_MESSAGES}: stable, lowercase snake_case. */
export type PasswordCommandMessage =
  | 'usage'
  | 'source_missing'
  | 'env_empty'
  | 'source_twice'
  | 'stdin_tty'
  | 'stdin_empty'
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
  | 'recover_usage'
  | 'recover_native_only'
  | 'recover_list_unsupported'
  | 'recover_team_not_found'
  | 'recover_no_way_in'
  | 'recover_target'
  | 'recover_admins_heading'
  | 'recover_owners_heading'
  | 'recover_account_line'
  | 'recover_no_admins'
  | 'recover_no_owners'
  | 'recover_plan_heading'
  | 'recover_plan_password'
  | 'recover_plan_reset_2fa'
  | 'recover_plan_sign_out'
  | 'recover_plan_create_admin'
  | 'recover_confirm'
  | 'recover_confirm_needed'
  | 'recover_cancelled'
  | 'recover_nothing_to_do'
  | 'recover_email_required'
  | 'recover_email_prompt'
  | 'recover_email_repeat'
  | 'recover_email_mismatch'
  | 'recover_create_password'
  | 'recover_choose'
  | 'recover_action_password'
  | 'recover_action_create_admin'
  | 'recover_action_reset_2fa'
  | 'recover_action_sign_out'
  | 'recover_done'
  | 'recover_created'
  | 'recover_audit_written'
  | 'recover_audit_failed'
  | 'recover_partial'
  | 'recover_not_notified'
  | 'root_refused'
  | 'root_allowed'
  | 'env_in_file'
  | 'stdin_truncated'
  | 'stdin_unreadable'
  | 'stdin_timeout'

/** Every message of the password commands, keyed by a stable, lowercase snake_case code. */
export const PASSWORD_COMMAND_MESSAGES: Readonly<Record<PasswordCommandMessage, string>> =
  Object.freeze({
    usage:
      'Usage: node strut auth:user:password <email> [--password-env <VAR>]. Without --password-env you are asked for the password in the terminal.',
    source_missing:
      'No password given, and there is no terminal to ask for one. Put the password in an environment variable and pass its NAME: --password-env <VAR> (the password itself is never accepted as a flag). Nothing was changed.',
    env_empty: 'Environment variable {name} is empty or not set. Nothing was changed.',
    source_twice:
      'Give the password one way: --password-env <VAR> or --password-stdin, not both. Nothing was changed.',
    stdin_tty:
      '--password-stdin reads piped input (node strut … --password-stdin < secret.txt). In a terminal, leave it out and you are asked for the password without it being shown. Nothing was changed.',
    stdin_empty: 'No password on standard input (the first line is empty). Nothing was changed.',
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
      "Binding a token to a team needs auth's migrations for team tokens (personal_access_tokens.team_id, team_members.membership_id). Run node strut auth:migration, then node strut migrate, and try again. Nothing was changed.",
    token_none: '{email} has no API tokens.',
    token_not_found: '{email} has no token with the id {id}. Nothing was changed.',
    token_revoked: 'Revoked token {id} of {email}. It stops working at once.',
    recover_usage:
      'Usage: node strut auth:recover (in a terminal, it asks what to do), or with flags: --list [--team <slug>], --email <email> [--reset-password | --password-env <VAR> | --password-stdin] [--reset-2fa] [--sign-out] --yes, --create-admin --email <email> (--password-env <VAR> | --password-stdin) --yes. There is no terminal here to ask in, so nothing was changed.',
    recover_native_only:
      'Account recovery needs the native identity engine. With the deprecated Better Auth identity (identity: "better-auth" in config/auth.ts), use its own admin tools.',
    recover_list_unsupported:
      "This app's identity store cannot list accounts by role (a custom store without listUserIdsWithRole). Name the account instead: node strut auth:recover --email <email> …",
    recover_team_not_found: 'No team has the slug or id {team}. Nothing was changed.',
    recover_no_way_in:
      'Removing the second factors would leave {email} with no way to sign in (no password, and email links are off). Set a password in the same run: add --reset-password (asked hidden), --password-env <VAR> or --password-stdin. Nothing was changed.',
    recover_target: 'Database: {target} (APP_ENV={environment})',
    recover_admins_heading: 'Platform admins (global role "admin"):',
    recover_owners_heading: 'Owners of team {team} (team role "owner"):',
    recover_account_line:
      '  {email}  {name}  created {created}  password {password}  two-factor {twoFactor}  passkeys {passkeys}',
    recover_no_admins:
      'No platform admins (global role "admin") in this database. Create one: node strut auth:recover --create-admin --email <email>',
    recover_no_owners: 'Team {team} has no owner.',
    recover_plan_heading: 'About to change {email}:',
    recover_plan_password: '  - set a new password (signs out every session and API token)',
    recover_plan_reset_2fa:
      '  - remove two-factor ({twoFactor}) with its recovery codes and {passkeys} passkey(s), and sign out every session and API token; the account enrolls again',
    recover_plan_sign_out:
      '  - sign out every session (remembered ones too) and revoke every API token',
    recover_plan_create_admin:
      'About to create {email} with the global role admin, email marked as confirmed.',
    recover_confirm: 'Go ahead?',
    recover_confirm_needed:
      'Changing an account without a terminal to confirm in needs --yes (check the plan above first). Nothing was changed.',
    recover_cancelled: 'Cancelled. Nothing was changed.',
    recover_nothing_to_do:
      'Say what to do for {email}: --reset-password (asked hidden), --password-env <VAR> or --password-stdin, --reset-2fa, --sign-out. Nothing was changed.',
    recover_email_required: '--create-admin needs --email <email>. Nothing was changed.',
    recover_email_prompt: 'Email of the account: ',
    recover_email_repeat: 'Type the email again to confirm: ',
    recover_email_mismatch: 'The two emails do not match. Nothing was changed.',
    recover_create_password: 'Password for the new admin {email}: ',
    recover_choose: 'What do you want to do?',
    recover_action_password: 'Reset a password',
    recover_action_create_admin: 'Create an admin',
    recover_action_reset_2fa: 'Reset two-factor and passkeys (they enroll again)',
    recover_action_sign_out: 'Sign a user out everywhere (sessions and API tokens)',
    recover_done:
      '{email}: password {password}; {sessions} session(s) and {tokens} API token(s) revoked; two-factor {twoFactor}; {passkeys} passkey(s) and {recoveryCodes} recovery code(s) removed.',
    recover_created: 'Created the admin {email} ({id}). Sign in with the password you set.',
    recover_audit_written: "Audit record written (storage/logs/auth_audit.log and the app's log).",
    recover_partial:
      '{email}: stopped part way ({reason}). Done before it stopped: {done}. Check the account and run the command again for the rest.',
    recover_not_notified:
      'The account owner was not mailed ({reason}). Tell them yourself if they should know.',
    root_refused:
      '{command} is running as root. Files it writes (SQLite journal files, storage/logs) would belong to root, and the app could no longer write them. Run it as the user the app runs as (for example sudo -u <app-user> node strut {command}), or pass --allow-root if the app itself runs as root. Nothing was changed.',
    root_allowed:
      'Running as root (--allow-root): files written now belong to root. Check the owner of database/ and storage/ afterwards.',
    env_in_file:
      '{name} is also defined in {files}, so the password may come from that file instead of from this command. Pick a variable name that no .env file defines and set it only for this command (for example from a secret manager), or leave out --password-env to be asked in the terminal. Nothing was changed.',
    stdin_timeout:
      'No password arrived on the pipe within {seconds} seconds. Check the command that writes it (is it waiting for a login?). Nothing was changed.',
    stdin_truncated:
      'The piped password is longer than the input limit and was not read. Nothing was changed.',
    stdin_unreadable:
      'The piped password contains control characters or bytes that are not text (a UTF-16 file from Windows PowerShell?). Save it as UTF-8, one line. Nothing was changed.',
    recover_audit_failed:
      'The change was made, but its audit record could not be written ({reason}). Write down what was done, and check storage/logs and config/logging.ts.',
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
