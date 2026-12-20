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

- Gate (`npm ci` + `npm run ci`, slot runner, once): 74 files, 1,335 tests passed, type tests clean,
  coverage 95.04 / 90.73 / 95.77 / 96.54 (stmts / branches / funcs / lines), build OK.
- Integration (`npm run test:integration`, slot runner; PostgreSQL 18, MySQL 8.4, MariaDB 11.4):
  8 files, 139 passed (125 before + 14 new). A first attempt failed in global setup only
  (PostgreSQL container not ready within 90 s under machine load; no test ran); the re-run passed.
  No containers left.
