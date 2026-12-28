/**
 * `identity/app-ports.ts`: the mailer and event sink the app and the operator commands share.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, test } from 'vitest'
import type { AuthMailer } from '../src/engine/ports/mailer.ts'
import { bootAppPorts, identityPorts, type PortSource } from '../src/identity/app-ports.ts'
import { AuthMailerToken } from '../src/tokens.ts'

const dirs: string[] = []
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

/** A container with an event bus (recording what it is given) and, optionally, a mailer. */
function fakeApp(mailer?: AuthMailer): { app: PortSource; emitted: string[] } {
  const emitted: string[] = []
  const bus = {
    emit: async (name: string) => {
      emitted.push(name)
      return { event: {}, delivered: 1, errors: [] }
    },
  }
  const values = new Map<unknown, unknown>()
  if (mailer) values.set(AuthMailerToken, mailer)
  const app = {
    container: { has: (key: unknown) => values.has(key) },
    make: (key: unknown) => {
      if (values.has(key)) return values.get(key)
      return bus
    },
  } as unknown as PortSource
  return { app, emitted }
}

function logger() {
  const warnings: { message: string; fields: unknown }[] = []
  const log = {
    warn: (message: string, fields?: unknown) => void warnings.push({ message, fields }),
    error: () => undefined,
    info: () => undefined,
    debug: () => undefined,
  }
  return { warnings, log: log as never }
}

describe('identityPorts', () => {
  test('uses the bound mailer, and says it mails', () => {
    const mailer: AuthMailer = { send: async () => undefined }
    const { log } = logger()
    const ports = identityPorts(fakeApp(mailer).app, log)
    expect(ports.mails).toBe(true)
    expect(ports.mailer).toBe(mailer)
  })

  test('without a mailer: a stand-in that logs the kind only (never the link), mails false', async () => {
    const { log, warnings } = logger()
    const ports = identityPorts(fakeApp().app, log)
    expect(ports.mails).toBe(false)
    await ports.mailer.send({
      kind: 'password-reset',
      to: 'ada@acme.test',
      url: 'https://app.test/reset?token=secret-link-value',
    } as never)
    expect(warnings).toHaveLength(1)
    expect(JSON.stringify(warnings)).not.toContain('secret-link-value')
    expect(JSON.stringify(warnings)).not.toContain('ada@acme.test')
    expect(warnings[0]?.fields).toEqual({ kind: 'password-reset' })
  })

  test('engine events reach the event bus under their public names', async () => {
    const { log } = logger()
    const { app, emitted } = fakeApp()
    const ports = identityPorts(app, log)
    await ports.events.emit({ type: 'session.revoked', userId: '1', at: 0, actorId: null } as never)
    expect(emitted).toEqual(['auth.session.revoked'])
  })
})

describe('bootAppPorts', () => {
  test('a folder that is not a bootable app: no ports, a reason, close() is harmless', async () => {
    const root = mkdtempSync(join(tmpdir(), 'sv-auth-ports-'))
    dirs.push(root)
    const booted = await bootAppPorts(root)
    expect(booted.ports).toBeUndefined()
    expect(booted.reason).toMatch(/^the app did not boot: /)
    expect(booted.reason?.length).toBeLessThan(260)
    await booted.close()
  })
})
