/**
 * `createFirstAdmin` on real MySQL 8.4 and MariaDB 11.4 servers, under truly parallel connections.
 *
 * Why a real server: "is there an admin yet?" reads rows that do not exist. On InnoDB a
 * `SELECT … FOR UPDATE` on missing rows takes only a gap lock, which two transactions can hold at
 * once (and READ COMMITTED takes none), so two runs could both see "none" and both insert. The
 * singleton guard row in `auth_locks` queues every run behind the first at any isolation level.
 * Only a real server shows that; the unit suite checks the rendered SQL.
 *
 * Each server is a throwaway container with a unique name, bound to 127.0.0.1 on a random port and
 * removed afterwards (also on failure). No Docker files are written (ADR-0006).
 */
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { rmSync } from 'node:fs'
import {
  Connection,
  connectMysqlFamily,
  replayInSandbox,
  runMigrations,
} from '@strutvane/framework/database'
import mysql from 'mysql2/promise'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import { createScryptHasher } from '../../src/engine/password/hasher.ts'
import { createFirstAdmin, FirstAdminError } from '../../src/first-admin.ts'
import { appMigrationsFolder } from '../support/compile-auth-schema.ts'
import { containerLabels, removeContainerSync, trackContainer } from '../support/docker-hygiene.ts'
import { containerMysql } from './mysql-tls.ts'

const hasher = createScryptHasher({ params: { logN: 14, r: 8, p: 1 } })
const RUNS = 8

function docker(...args: string[]): string {
  return execFileSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

interface Server {
  readonly name: string
  uri: string
}

async function waitForServer(uri: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs
  let last: unknown
  while (Date.now() < deadline) {
    try {
      const c = await mysql.createConnection(containerMysql(uri))
      await c.query('SELECT 1')
      await c.end()
      return
    } catch (error) {
      last = error
      await new Promise((r) => setTimeout(r, 1000))
    }
  }
  throw new Error(`the server did not become ready: ${String(last)}`)
}

const ENGINES = [
  { label: 'MySQL 8.4', image: 'mysql:8.4', env: 'MYSQL_ROOT_PASSWORD', db: 'MYSQL_DATABASE' },
  {
    label: 'MariaDB 11.4',
    image: 'mariadb:11.4',
    env: 'MARIADB_ROOT_PASSWORD',
    db: 'MARIADB_DATABASE',
  },
] as const

describe.each(ENGINES)('createFirstAdmin on $label (real parallel connections)', (engine) => {
  const server: Server = {
    name: `sv-auth-it-fa-${engine.image.split(':')[0]}-${randomBytes(4).toString('hex')}`,
    uri: '',
  }
  let untrack = (): void => undefined
  /** Remove the container and its volumes (`docker rm -fv`); never fails. */
  const remove = (): void => {
    removeContainerSync(server.name)
    untrack()
  }

  beforeAll(async () => {
    const password = randomBytes(12).toString('hex')
    // Tracked before `docker run`: a run that times out half-way may still have created it.
    untrack = trackContainer(server.name)
    docker(
      'run',
      '--rm',
      '-d',
      '--name',
      server.name,
      ...containerLabels(),
      '-e',
      `${engine.env}=${password}`,
      '-e',
      `${engine.db}=app`,
      '-p',
      '127.0.0.1::3306',
      engine.image,
    )
    try {
      const port = docker('port', server.name, '3306/tcp').split('\n')[0]?.split(':').pop()
      if (!port) throw new Error('could not read the mapped port')
      server.uri = `mysql://root:${password}@127.0.0.1:${port}/app`
      await waitForServer(server.uri, 150_000)
      // The schema as an app gets it: the skeleton's users migration, then auth's migrations.
      const dir = appMigrationsFolder()
      const connection = new Connection(await connectMysqlFamily(containerMysql(server.uri)))
      try {
        const replay = await replayInSandbox(dir, { timeoutMs: 120_000 })
        await runMigrations(connection, replay)
      } finally {
        await connection.close()
        rmSync(dir, { recursive: true, force: true })
      }
    } catch (error) {
      remove()
      throw error
    }
  }, 240_000)

  afterAll(remove)

  for (const isolation of ['REPEATABLE READ', 'READ COMMITTED'] as const) {
    test(`${isolation}: of ${RUNS} parallel runs exactly one creates the admin`, async () => {
      const admin = await mysql.createConnection(containerMysql(server.uri))
      const role = `ops${isolation === 'READ COMMITTED' ? 'rc' : 'rr'}`
      try {
        // New connections take the global level, so every run below uses it.
        await admin.query(`SET GLOBAL TRANSACTION ISOLATION LEVEL ${isolation}`)
        const connections = await Promise.all(
          Array.from(
            { length: RUNS },
            async () => new Connection(await connectMysqlFamily(containerMysql(server.uri))),
          ),
        )
        try {
          const results = await Promise.allSettled(
            connections.map((c, i) =>
              createFirstAdmin(c, { email: `${role}-${i}@app.test`, role }, { hasher }),
            ),
          )
          const won = results.filter((r) => r.status === 'fulfilled')
          expect(won).toHaveLength(1)
          for (const r of results)
            if (r.status === 'rejected') {
              expect(r.reason).toBeInstanceOf(FirstAdminError)
              expect((r.reason as FirstAdminError).code).toBe('first_admin_exists')
            }
          const [rows] = await admin.query('SELECT user_id FROM user_roles WHERE role = ?', [role])
          expect(rows).toHaveLength(1)
          // Losers wrote nothing: one user row for this role's runs.
          const [users] = await admin.query('SELECT id FROM users WHERE email LIKE ?', [
            `${role}-%`,
          ])
          expect(users).toHaveLength(1)
        } finally {
          await Promise.all(connections.map((c) => c.close()))
        }
      } finally {
        await admin.query('SET GLOBAL TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        await admin.end()
      }
    })
  }

  test('the guard row is created once and survives; a re-run is refused and changes nothing', async () => {
    const connection = new Connection(await connectMysqlFamily(containerMysql(server.uri)))
    const admin = await mysql.createConnection(containerMysql(server.uri))
    try {
      await createFirstAdmin(connection, { email: 'boss@app.test' }, { hasher })
      await expect(
        createFirstAdmin(connection, { email: 'boss-2@app.test' }, { hasher }),
      ).rejects.toMatchObject({ code: 'first_admin_exists' })
      const [guard] = await admin.query('SELECT name FROM auth_locks')
      expect(guard).toEqual([{ name: 'first-admin' }])
    } finally {
      await connection.close()
      await admin.end()
    }
  })
})
