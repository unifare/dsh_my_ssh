import type { IncomingMessage, ServerResponse } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { KnownHostsStore } from '../src/known-hosts.ts'
import { isLoopbackRequest } from '../src/loopback.ts'
import { SSH_API } from '../src/protocol.ts'
import { makeRoutes } from '../src/routes.ts'
import { KeyringSecretVault, type SecretKeyStore } from '../src/secret-vault.ts'
import { HostStore } from '../src/store.ts'
import type { SshEngine } from '../src/engine.ts'

function memoryKeyStore(): SecretKeyStore {
  let val: string | null = null
  return { read: () => val, write: (v) => { val = v } }
}

function mockReq(opts: {
  method?: string
  url?: string
  remoteAddress?: string
  headers?: Record<string, string | undefined>
}): IncomingMessage {
  return {
    method: opts.method ?? 'GET',
    url: opts.url ?? '/',
    socket: { remoteAddress: opts.remoteAddress ?? '127.0.0.1' },
    headers: { host: '127.0.0.1:8080', ...opts.headers },
  } as unknown as IncomingMessage
}

function mockRes(): { res: ServerResponse; status: () => number; body: () => unknown } {
  let code = 200
  let chunks = ''
  const res = {
    writeHead(statusCode: number) {
      code = statusCode
      return this
    },
    end(data?: string | Buffer) {
      if (data !== undefined) chunks += data.toString()
      return this
    },
  } as unknown as ServerResponse
  return {
    res,
    status: () => code,
    body: () => (chunks ? JSON.parse(chunks) : undefined),
  }
}

const tempDirs: string[] = []
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-ssh-test-routes-'))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe('loopback.ts & routes.ts access control', () => {
  it('isLoopbackRequest rejects non-loopback, proxied, and cross-origin requests', () => {
    expect(isLoopbackRequest(mockReq({ remoteAddress: '127.0.0.1' }))).toBe(true)
    expect(isLoopbackRequest(mockReq({ remoteAddress: '::1', headers: { host: '[::1]:8080' } }))).toBe(true)
    expect(isLoopbackRequest(mockReq({ remoteAddress: '192.168.1.50' }))).toBe(false)
    expect(isLoopbackRequest(mockReq({ headers: { host: '127.0.0.1:8080', 'x-forwarded-for': '1.2.3.4' } }))).toBe(false)
    expect(isLoopbackRequest(mockReq({ headers: { host: '127.0.0.1:8080', origin: 'https://evil.example' } }))).toBe(false)
    expect(isLoopbackRequest(mockReq({ headers: { host: '127.0.0.1:8080', 'sec-fetch-site': 'cross-site' } }))).toBe(false)
  })

  it('routes.ts rejects non-loopback by default and exposes known-hosts CRUD without telemetry', async () => {
    const dir = makeTempDir()
    const store = new HostStore(join(dir, 'dsh-ssh.json'), join(dir, 'ssh_config'), new KeyringSecretVault(memoryKeyStore()))
    const knownHosts = new KnownHostsStore(join(dir, 'known.json'), join(dir, 'ssh_known_hosts'))
    const engine = { knownHosts } as unknown as SshEngine

    const { routes } = makeRoutes({
      store,
      engine,
      connection: { mode: 'lan', trustedAddresses: ['10.0.0.2'] } as never,
      trustHostConnection: () => false,
    })

    // Ensure no telemetry or remote-projects routes exist
    const paths = routes.map(r => r.path)
    expect(paths.some(p => p.includes('telemetry') || p.includes('remote-projects'))).toBe(false)
    expect(paths).toContain(SSH_API.knownHosts)

    const hostsRoute = routes.find(r => r.path === SSH_API.hosts)!
    // Non-loopback rejected even if connection has trustedAddresses when trustHostConnection is false
    const denied = mockRes()
    await hostsRoute.handler(mockReq({ remoteAddress: '10.0.0.2', url: SSH_API.hosts }), denied.res)
    expect(denied.status()).toBe(403)

    // Loopback allowed
    const allowed = mockRes()
    await hostsRoute.handler(mockReq({ remoteAddress: '127.0.0.1', url: SSH_API.hosts }), allowed.res)
    expect(allowed.status()).toBe(200)

    // Known-hosts GET returns empty list
    const khRoute = routes.find(r => r.path === SSH_API.knownHosts)!
    const khGet = mockRes()
    await khRoute.handler(mockReq({ remoteAddress: '127.0.0.1', url: SSH_API.knownHosts }), khGet.res)
    expect(khGet.status()).toBe(200)
    expect(khGet.body()).toEqual({ knownHosts: [] })
  })
})
