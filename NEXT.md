# feat/auth-kits: auth kits for @strutvane/auth (RFC-0030, hub PR #78)

Kits are presets of the `config/auth.ts` switches: `api` (Sanctum), `headless` (Fortify),
`basic` (Breeze), `full` (Jetstream, default). Auth reads only the switches, never the kit name.

## Done

- `src/kits.ts` (subpath `@strutvane/auth/kits`): the table as data (`AUTH_KITS`), `kitFeatures`
  (answers for registration / teams / sign-in method; asked switches default off), `kitsMatching`,
  `planKitSwitch` (asked switches keep their value; hand-changed ones are kept unless
  `resetCustom`).
- `src/kit-source.ts`: edits only the `features` object of `config/auth.ts` (literal true/false
  entries, a marker comment); refuses spreads, expressions, duplicates; keeps CRLF; never throws
  (fuzzed in `test/kit-source.test.ts`).
- `src/kit-command.ts` `auth:kit` (registered in `commands.ts` with one line, wrapped by
  `guardedCommand`): status; upgrade copies missing migrations; downgrade counts through
  `IdentityAdmin.kitImpact` (`store.credentialImpact`, one SQL query per engine), refuses teams
  data and stranded accounts, revokes tokens before writing (`kitSwitch.revokeAllTokens`), needs
  `--confirm` or a typed kit name (`readVisible`), atomic file replace.
- `install:auth --kit`; `authConfigSource(kit)` replaces the old hand-written default.
- `GET {api}/auth/features` (`src/features-report.ts`, provider case).
- New switches `browserSessions` (routes + service gated) and `screens`; passkeys block derived
  from `APP_URL` when missing (the installer writes `passkeys: true` without one: boot failed).

## Security review (security-reviewer agent, on a9fac41): no critical or high

Fixed on this branch, each with a test:
- counting refuses an app whose identity would be in memory unless it asks for memory;
- a run on the kit already written sweeps live API tokens when API tokens are off (after the
  restart, or after a hand edit), and the restart message says to run it again;
- every kit switch must load exactly as the text reads, or nothing is written;
- an entry on the `features {` line is moved below the marker, and non-kit entries must survive;
- an edit made while the prompt waited is never overwritten;
- the passkeys hint names the derived relying party and says to pin it in production.

Left: no audit record of a kit switch or of the mass token revoke yet (waits for the shared audit
helper of feat/auth-recover); a stored-rpId check at boot.

## Verified (targeted runs only, through capped.cmd; full gate is GitHub CI)

- lint + typecheck clean; kits 14, kit-source, kit-command 19, store contract (memory, SQLite,
  PGlite), features endpoint 4, kit-switch (3 stores), hidden-prompt, provider-v2, v2-decisions,
  feature-defaults and the other affected files: all passed (agent-reported).

## Left (and why)

- Teams follow tenancy: `config/tenancy.ts` turns teams on; `auth:kit` cannot change tenancy
  (it is the framework's). The status says so.
- Upgrades copy missing migrations and print `node strut migrate`: add-on commands cannot call
  other CLI commands, and running migrations here would duplicate migrate's production guard.
- ui gating of screens: ui must read `GET /auth/features` (strutvane-ui change).
- The audit record of an `auth:kit` run (RFC-0030 §2.1 step 5): waits for `auth:recover`'s
  audit helper (feat/auth-recover) so both share one.
- A top-level `registration: true` is not edited: `auth:kit` refuses and says to remove it.
- A token created between `revokeAllTokens` and the file write survives (the app is still on
  the old kit then); a second `auth:kit` run revokes nothing new because the switch is off. Restart
  the app after a downgrade.

## Next

- CI on the PR (Linux, Windows, macOS); fix anything the full suite finds.
- After RFC-0030 is accepted: the installer (create-strutvane `feat/auth-choice`) consumes
  `@strutvane/auth/kits` once this is released.
