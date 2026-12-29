import { createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { buildConnectConfig, DEFAULTS, type PoolConfig } from '../src/engine/connection-pool.ts'
import {
  computeHostKeyFingerprint,
  formatHostKey,
  KnownHostsStore,
  parseHostKeyType,
} from '../src/known-hosts.ts'
import type { SshHostEntry } from '../src/protocol.ts'

function makeFakeSshKey(type: string, seed: string): Buffer {
  const typeBuf = Buffer.from(type, 'utf8')
  const lenBuf = Buffer.alloc(4)
  lenBuf.writeUInt32BE(typeBuf.length, 0)
  return Buffer.concat([lenBuf, typeBuf, Buffer.from(seed, 'utf8')])
}

const tempDirs: string[] = []
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-ssh-test-kh-'))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!
    rmSync(dir, { recursive: true, force: true })
  }
})

const BASE_POOL_CONFIG: PoolConfig = {
  ...DEFAULTS,
  connectTimeoutMs: 5000,
  keepaliveIntervalMs: 10000,
  hostKeyPolicy: 'tofu',
  allowProxyCommand: false,
}

const BASE_HOST: SshHostEntry = {
  alias: 'example',
  host: 'example.internal',
  port: 22,
  user: 'ubuntu',
  auth: { kind: 'password', password: 'pw' },
  proxyJump: [],
  tags: [],
  createdAt: 1,
  updatedAt: 1,
}

describe('KnownHostsStore & connection-pool hostVerifier', () => {
  it('computes OpenSSH SHA256 fingerprints and parses key types', () => {
    const key = makeFakeSshKey('ssh-ed25519', 'key-material-1')
    expect(parseHostKeyType(key)).toBe('ssh-ed25519')
    expect(computeHostKeyFingerprint(key)).toMatch(/^SHA256:[A-Za-z0-9+/]+$/)
    expect(formatHostKey('Example.COM', 22)).toBe('example.com')
    expect(formatHostKey('Example.COM', 2222)).toBe('[example.com]:2222')
  })

  it('rejects unknown key in strict mode, records pending, and accepts after approve()', () => {
    const dir = makeTempDir()
    const store = new KnownHostsStore(join(dir, 'known.json'), join(dir, 'ssh_known_hosts'))
    const key = makeFakeSshKey('ssh-ed25519', 'strict-host-key')

    const r1 = store.verify('strict.host', 22, key, 'strict')
    expect(r1.ok).toBe(false)
    expect(r1.reason).toBe('unknown')

    const pending = store.find('strict.host')
    expect(pending?.status).toBe('pending')
    expect(pending?.fingerprint).toBe(computeHostKeyFingerprint(key))

    // Approving moves status to trusted
    const approved = store.approve('strict.host', pending!.fingerprint)
    expect(approved.status).toBe('trusted')

    const r2 = store.verify('strict.host', 22, key, 'strict')
    expect(r2.ok).toBe(true)
    expect(r2.reason).toBe('trusted')
  })

  it('trusts unknown key on first use in TOFU mode and persists it', () => {
    const dir = makeTempDir()
    const store = new KnownHostsStore(join(dir, 'known.json'), join(dir, 'ssh_known_hosts'))
    const key = makeFakeSshKey('ssh-ed25519', 'tofu-key-1')

    const r1 = store.verify('tofu.host', 2222, key, 'tofu')
    expect(r1.ok).toBe(true)
    expect(r1.reason).toBe('tofu-trusted')

    const saved = store.find('[tofu.host]:2222')
    expect(saved?.status).toBe('trusted')
    expect(saved?.source).toBe('tofu')

    const r2 = store.verify('tofu.host', 2222, key, 'tofu')
    expect(r2.ok).toBe(true)
    expect(r2.reason).toBe('trusted')
  })

  it('ALWAYS rejects changed/mismatched host key in tofu, strict, and off modes', () => {
    const dir = makeTempDir()
    const store = new KnownHostsStore(join(dir, 'known.json'), join(dir, 'ssh_known_hosts'))
    const originalKey = makeFakeSshKey('ssh-ed25519', 'original-key')
    const changedKey = makeFakeSshKey('ssh-ed25519', 'attacker-mitm-key')

    expect(store.verify('prod.host', 22, originalKey, 'tofu').ok).toBe(true)

    for (const policy of ['tofu', 'strict', 'off'] as const) {
      const res = store.verify('prod.host', 22, changedKey, policy)
      expect(res.ok).toBe(false)
      expect(res.reason).toBe('mismatch')
      expect(res.expectedFingerprint).toBe(computeHostKeyFingerprint(originalKey))
    }
  })

  it('supports ~/.ssh/known_hosts (plain, hashed |1|, and @revoked)', () => {
    const dir = makeTempDir()
    const sshKh = join(dir, 'ssh_known_hosts')
    const plainKey = makeFakeSshKey('ssh-ed25519', 'plain-ssh-kh')
    const hashedKey = makeFakeSshKey('ssh-ed25519', 'hashed-ssh-kh')
    const revokedKey = makeFakeSshKey('ssh-ed25519', 'revoked-ssh-kh')

    const salt = randomBytes(20)
    const hashedHost = `|1|${salt.toString('base64')}|${createHmac('sha1', salt).update('hashed.host', 'utf8').digest('base64')}`

    writeFileSync(
      sshKh,
      [
        `plain.host ssh-ed25519 ${plainKey.toString('base64')}`,
        `${hashedHost} ssh-ed25519 ${hashedKey.toString('base64')}`,
        `@revoked revoked.host ssh-ed25519 ${revokedKey.toString('base64')}`,
      ].join('\n'),
      'utf8',
    )

    const store = new KnownHostsStore(join(dir, 'known.json'), sshKh)
    expect(store.verify('plain.host', 22, plainKey, 'strict').ok).toBe(true)
    expect(store.verify('hashed.host', 22, hashedKey, 'strict').ok).toBe(true)

    const revokedRes = store.verify('revoked.host', 22, revokedKey, 'off')
    expect(revokedRes.ok).toBe(false)
    expect(revokedRes.reason).toBe('revoked')
  })

  it('wires hostVerifier in buildConnectConfig and invokes onHostKeyRejected', () => {
    const dir = makeTempDir()
    const store = new KnownHostsStore(join(dir, 'known.json'), join(dir, 'ssh_known_hosts'))
    const key = makeFakeSshKey('ssh-ed25519', 'verifier-test')
    const rejected: string[] = []

    const strictCfg = buildConnectConfig(
      BASE_HOST,
      undefined,
      { ...BASE_POOL_CONFIG, hostKeyPolicy: 'strict' },
      store,
      (res) => rejected.push(res.reason),
    )

    expect(typeof strictCfg.hostVerifier).toBe('function')
    expect((strictCfg.hostVerifier as (k: Buffer | string) => boolean)(key)).toBe(false)
    expect(rejected).toEqual(['unknown'])

    const tofuCfg = buildConnectConfig(
      BASE_HOST,
      undefined,
      { ...BASE_POOL_CONFIG, hostKeyPolicy: 'tofu' },
      store,
    )
    expect((tofuCfg.hostVerifier as (k: Buffer | string) => boolean)(key)).toBe(true)
  })
})
