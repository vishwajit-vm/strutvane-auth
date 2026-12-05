// The provider must never boot with the package defaults while the app's config/auth.ts
// says otherwise, and auth must read tenancy exactly as the framework's ORM does.
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp, HooksToken } from '@strutvane/framework/core'
import { afterEach, describe, expect, test } from 'vitest'
import { AUTH_CONFIG_NOT_LOADED, projectRoot, tenancySettings } from '../src/app-config.ts'
import { createAuthProvider } from '../src/provider.ts'

const BASE = 'http://localhost:3000'
const dirs: string[] = []
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true })
})

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sv-auth-config-'))
  dirs.push(root)
  for (const [path, content] of Object.entries(files)) {
    await mkdir(join(root, path, '..'), { recursive: true })
    await writeFile(join(root, path), content)
  }
  return root
}

const AUTH_FILE = 'export default { features: { password: true, twoFactor: true } }\n'

/** Boot an app whose config tree holds exactly `config`, and send one request through auth. */
async function bootWith(root: string, config: Record<string, unknown>) {
  const app = createApp({
    config: { app: { root, url: BASE }, ...config },
    providers: [createAuthProvider()],
  })
  await app.boot()
  const send = async (method: string, path: string) =>
    (await app.make(HooksToken).run('http.onRequest', {
      request: new Request(`${BASE}${path}`, { method, headers: { origin: BASE } }),
      actor: null,
      tenant: undefined,
      clientAddress: '127.0.0.1',
    })) as { response?: Response }
  return { app, send }
}

describe('config/auth.ts must be loaded', () => {
  test('a config/auth.ts the app never registered stops the boot, naming the fix', async () => {
    const root = await project({ 'config/auth.ts': AUTH_FILE })
    const app = createApp({
      config: { app: { root, url: BASE } },
      providers: [createAuthProvider()],
    })
    const error = await app.boot().then(
      () => undefined,
      (e: unknown) => e,
    )
    // The core may wrap a provider's boot failure: find the BootError in the cause chain.
    let found: unknown = error
    while (found instanceof Error && (found as { code?: unknown }).code !== AUTH_CONFIG_NOT_LOADED)
      found = found.cause
    expect(found, String(error)).toBeInstanceOf(Error)
    const boot = found as Error & { code: string; hint: string }
    expect(boot.name).toBe('BootError')
    expect(boot.message).toMatch(/config\/auth\.ts/)
    expect(boot.hint).toMatch(/defineConfig\(\(\) => authSettings\)/)
  })

  test('registered, its features are on: the two-factor routes answer (401, not 404)', async () => {
    const root = await project({ 'config/auth.ts': AUTH_FILE })
    const { send } = await bootWith(root, {
      auth: { features: { password: true, twoFactor: true } },
    })
    const result = await send('POST', '/api/auth/user/two-factor-authentication')
    expect(result.response?.status).toBe(401)
  })

  test('an app without config/auth.ts still boots with the defaults (nothing to load)', async () => {
    const root = await project({})
    const { send } = await bootWith(root, {})
    const result = await send('POST', '/api/auth/user/two-factor-authentication')
    expect(result.response?.status).toBe(404)
  })
})

describe('tenancy is read like the framework reads it', () => {
  test('the config tree wins; else config/tenancy.ts; else single-tenant', async () => {
    const root = await project({ 'config/tenancy.ts': 'export default { enabled: true }\n' })
    expect(await tenancySettings({ enabled: false }, root)).toEqual({ enabled: false })
    expect(await tenancySettings(undefined, root)).toEqual({ enabled: true })
    expect(await tenancySettings(undefined, await project({}))).toBeUndefined()
  })

  test('teams on in config/tenancy.ts only: the tenant routes exist (401, not 404)', async () => {
    const root = await project({ 'config/tenancy.ts': 'export default { enabled: true }\n' })
    const { send } = await bootWith(root, {})
    expect((await send('GET', '/api/auth/tenants')).response?.status).toBe(401)
    const off = await project({ 'config/tenancy.ts': 'export default { enabled: false }\n' })
    expect(
      (await (await bootWith(off, {})).send('GET', '/api/auth/tenants')).response?.status,
    ).toBe(404)
  })

  test('projectRoot prefers the application basePath, then the fallback', () => {
    expect(projectRoot({ basePath: '/srv/blog' }, '/cwd')).toBe('/srv/blog')
    expect(projectRoot({ basePath: '' }, '/cwd')).toBe('/cwd')
    expect(projectRoot({}, '/cwd')).toBe('/cwd')
  })
})
