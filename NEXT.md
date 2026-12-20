# fix/0.5.5-sign-in-methods: @strutvane/auth 0.5.5 (2026-12-20)

Fixes auth#35 (removing a passkey must keep a way to sign in, atomically) and auth#36 (an unknown
session `method` must not throw). Both found while reviewing RFC-0025 (strutvane#60); #36 must ship
before any release that writes a new method value (`'social'`).

## Done

- **#35 store port:** `AuthStore.deletePasskeyKeepingSignIn(userId, id, counted)` →
  `'ok' | 'not-found' | 'last-sign-in-method'`; `SignInCredential = 'password' | 'passkey'`
  (each store keys its checks by a `Record<SignInCredential, …>`, so a new kind fails to compile
  until every store handles it). Lock: the user's `users` row (`FOR UPDATE` on PostgreSQL;
  MySQL/MariaDB also lock-read the passkey rows, because a plain read may use an older
  REPEATABLE READ snapshot); SQLite `BEGIN IMMEDIATE`; memory synchronous.
- **#35 rule** (`src/engine/core/sign-in-methods.ts`): password counts only with
  `features.password`; other passkeys count; `features.emailLink` on → no guard (every account
  keeps the email way in); passkeys off → no guard (a leftover passkey is no way in); a password
  reset by email is recovery, not a way in.
- **#35 services:** `passkeys.remove` → 409 `last_sign_in_method` (catalog message + registered
  title with the fix hint; `not_found` is checked first, so another account learns nothing).
  New `system.removePasskey({ userId, passkeyId, allowLastSignInMethod? })`: guarded by default,
  operators bypass only explicitly. `forgetUser` and password-reset removal stay unguarded (as
  documented).
- **#36:** `SessionMethod = LoginMethod | 'unknown'` (in `ports/events.ts`). Stores read an unknown
  `method` as `'unknown'` (`src/engine/store/session-method.ts`: one warning per distinct value,
  sanitised, max 32 per store, broken logger ignored); unknown `state` still throws. Store
  factories take `{ logger }`; `app-identity.ts` passes the framework logger. Public types widened:
  `AuthState.session.method`, `SessionView.method`, `SessionRecord.method`, `login` event `method`.
- Tests: store contract (all stores incl. MySQL/MariaDB), `test/engine/sign-in-methods.test.ts`
  (3 stores), races in `test/engine/store-contract.test.ts` (memory, SQLite two connections,
  PGlite) and on real servers (`test/integration/postgres-store.test.ts`: lock-wait + 25×2 + 6-way;
  `mysql-identity.test.ts`: 10×2 + 6-way), type-level tests in `test/engine/types.test-d.ts`.
- README, CLAUDE.md, changeset → 0.5.5 (CHANGELOG, package.json, lockfile lines 3/9).

## Review round (2026-12-20, same branch, still 0.5.5)

- **Locking reads at every isolation level:** PostgreSQL `deletePasskeyKeepingSignIn` now locks
  the users row, then `SELECT id FROM passkeys WHERE user_id = $1 FOR UPDATE`, and decides from
  that list. The existing last-owner guard (`changeRole`: `changeMemberRole`,
  `removeMemberWithTokens`) now locks the team row, then the member rows `FOR UPDATE`, and decides
  in code (as MySQL already did). Both run in `retryOnConflict` (`src/engine/store/retry.ts`:
  40001/40P01, 4 attempts, then the error is thrown, fail closed). MySQL/MariaDB: already decided
  from locked rows; unchanged.
- **Tests on real PostgreSQL** at `default_transaction_isolation` read committed, repeatable read
  and serializable (pool `options: -c …`, checked with `SHOW transaction_isolation`): lock-wait,
  25×2 and 6-way passkey races, last-owner lock-wait, 25×2 last-owner race (demote/remove), and
  `removeMemberWithTokens`. A rejection is allowed only as 40001/40P01; never zero passkeys or
  owners. Mutation check: with the plain reads put back, 8 of these fail (all 6 at repeatable
  read, both lock-wait tests at serializable); read committed passes either way.
- **Operators through the same lock:** `deletePasskeyKeepingSignIn(…, { allowLast })` →
  `'ok-last'` when the last way in went; `system.removePasskey` returns it. Every removal
  (guard on or off) uses the locked operation. `removeCredentials` and `forgetUser` documented on
  the port as the deliberate unguarded exceptions.
- **Non-breaking for custom stores:** the method is optional on the port; without it user
  removals fail closed (`last-sign-in-method`, one warning), an operator's explicit removal still
  works (`'ok-last'`). CHANGELOG has "Type changes".
- **Stored method carried through copies:** `SessionRecord.storedMethod?` holds an unknown
  method's text; `carriedMethod()` copies it into a second-factor completion or impersonation
  session, and the stores write it back (`methodToStore`), never the literal `'unknown'`.
- **Identity contract:** it has no conflict code, so `last_sign_in_method` stays
  `validation_failed` (like `last_admin`); said in the CHANGELOG.

## Open / follow-ups

- `@strutvane/ui` (or any consumer) switching over `AuthState.session.method` / the sessions list
  must handle `'unknown'` (type widening; no runtime break).
- RFC-0025 (social unlink) must use the same users-row lock and add `'linked-account'` to
  `SignInCredential`.
- No hub RFC was written for the additive `system.removePasskey` / store method; the coordinator
  decides whether RFC-0025 should record them.

## How to verify

`npm ci && npm run ci`, then `npm run test:integration` (Docker: PostgreSQL 18, MySQL 8.4,
MariaDB 11.4).

## Results (2026-12-20, agent-reported)

After the review round (once each, slot runner):

- Gate: 75 files, 1,357 tests passed, type tests clean, coverage 95.06 / 90.92 / 95.82 / 96.57,
  build OK.
- Integration: 8 files, 162 passed (139 + 21 isolation-level + 1 operator + 4 MySQL/MariaDB
  contract). No containers left.

Before the review round:

- Gate (`npm ci` + `npm run ci`, slot runner, once): 74 files, 1,335 tests passed, type tests clean,
  coverage 95.04 / 90.73 / 95.77 / 96.54 (stmts / branches / funcs / lines), build OK.
- Integration (`npm run test:integration`, slot runner; PostgreSQL 18, MySQL 8.4, MariaDB 11.4):
  8 files, 139 passed (125 before + 14 new). A first attempt failed in global setup only
  (PostgreSQL container not ready within 90 s under machine load; no test ran); the re-run passed.
  No containers left.
