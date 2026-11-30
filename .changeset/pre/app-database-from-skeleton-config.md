---
'@strutvane/auth': patch
---

Find the app's database in a new Strutvane app. The skeleton's `config/app.ts` and `config/database.ts` default-export the framework's `defineConfig((env) => …)`, and the database password is read from `.env` only. Auth read those files as plain objects, so on a new SQLite or PostgreSQL app `node strut auth:user:create` (and every `auth:*` / `tenant:*` command and seeder) saw no database and refused with "This app keeps accounts in memory", and sign-in then answered 401.

Auth now builds such files with the framework's own `Env` reader and resolves the database through the framework's `databaseSettings`, exactly like the app and `node strut migrate`: the SQLite file, or the PostgreSQL server, database, role, `DB_PASSWORD` / `DB_URL` and TLS mode (`DB_TEST_DATABASE` under `APP_ENV=testing`; plaintext to another machine refused in production). The booted provider uses the same rules, so a PostgreSQL app no longer opens auth's pool with default connection settings. A wrong `DB_*` value now stops the command with the key named (exit 3). The older `config/database.ts` shape with a `connection` object works as before.
