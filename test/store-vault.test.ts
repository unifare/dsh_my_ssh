import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { isSecretEnvelope, KeyringSecretVault, type SecretKeyStore } from '../src/secret-vault.ts'
import { HostStore } from '../src/store.ts'

function memoryKeyStore(initial: string | null = null): SecretKeyStore {
  let stored = initial
  return {
    read: () => stored,
    write: (value: string) => {
      stored = value
    },
  }
}

const tempDirs: string[] = []
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-ssh-test-vault-'))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('KeyringSecretVault (AES-256-GCM)', () => {
  it('encrypts and decrypts with AAD context binding', () => {
    const vault = new KeyringSecretVault(memoryKeyStore())
    const envelope = vault.encrypt('super-secret-password', 'host:prod:password')

    expect(isSecretEnvelope(envelope)).toBe(true)
    expect(envelope.version).toBe(1)
    expect(envelope.algorithm).toBe('aes-256-gcm')
    expect(envelope.ciphertext).not.toContain('super-secret-password')

    expect(vault.decrypt(envelope, 'host:prod:password')).toBe('super-secret-password')
    expect(() => vault.decrypt(envelope, 'host:other:password')).toThrow(/cannot be decrypted/)
  })

  it('rejects tampered ciphertext, tag, or missing master key', () => {
    const store = memoryKeyStore()
    const vault = new KeyringSecretVault(store)
    const envelope = vault.encrypt('token-123', 'ctx')

    const tamperedTag = { ...envelope, tag: Buffer.alloc(16, 0).toString('base64') }
    expect(() => vault.decrypt(tamperedTag, 'ctx')).toThrow(/cannot be decrypted/)

    const invalidIv = { ...envelope, iv: Buffer.alloc(4, 1).toString('base64') }
    expect(() => vault.decrypt(invalidIv, 'ctx')).toThrow(/invalid/)

    const emptyVault = new KeyringSecretVault(memoryKeyStore(null))
    expect(() => emptyVault.decrypt(envelope, 'ctx')).toThrow(/no dsh-ssh master key/)
  })
})

describe('HostStore (~/.dsh/dsh-ssh.json compatibility)', () => {
  it('persists encrypted secrets in dsh-ssh.json and reads summaries without touching keychain', () => {
    const dir = makeTempDir()
    const storeFile = join(dir, 'dsh-ssh.json')
    const vault = new KeyringSecretVault(memoryKeyStore())
    const store = new HostStore(storeFile, join(dir, 'missing-ssh-config'), vault)

    const added = store.create({
      alias: 'prod-web',
      host: '10.0.0.5',
      port: 2222,
      user: 'deploy',
      auth: { kind: 'password', password: 'my-db-password' },
      tags: ['prod'],
    })

    expect(added.alias).toBe('prod-web')
    expect(added.auth.password).toBe('my-db-password')

    // Raw JSON on disk must contain version 2 and an AES-256-GCM SecretEnvelope, never plaintext
    const raw = JSON.parse(readFileSync(storeFile, 'utf8')) as {
      version: number
      hosts: Array<{ alias: string; auth: { password?: unknown } }>
    }
    expect(raw.version).toBe(2)
    expect(raw.hosts).toHaveLength(1)
    expect(isSecretEnvelope(raw.hosts[0]!.auth.password)).toBe(true)

    // Summary reader with a failing keychain must still succeed
    const failingVault: SecretKeyStore = {
      read: () => { throw new Error('keychain locked') },
      write: () => { throw new Error('keychain locked') },
    }
    const readOnlyStore = new HostStore(storeFile, join(dir, 'missing-ssh-config'), new KeyringSecretVault(failingVault))
    expect(readOnlyStore.hasStoredHosts()).toBe(true)
    const summaries = readOnlyStore.listPanelSummaries()
    expect(summaries).toHaveLength(1)
    expect(summaries[0]!.alias).toBe('prod-web')
    expect(summaries[0]!.host).toBe('10.0.0.5')
    expect(summaries[0]!.port).toBe(2222)
    expect(() => readOnlyStore.find('prod-web')).toThrow(/keychain/)

    // Same vault decrypts cleanly
    const found = store.find('prod-web')
    expect(found?.auth.password).toBe('my-db-password')
  })

  it('migrates legacy v1 plaintext secrets in dsh-ssh.json on load', () => {
    const dir = makeTempDir()
    const storeFile = join(dir, 'dsh-ssh.json')
    writeFileSync(storeFile, JSON.stringify({
      version: 1,
      hosts: [
        {
          alias: 'legacy-box',
          host: '192.168.1.10',
          port: 22,
          user: 'root',
          auth: { kind: 'password', password: 'legacy-plaintext-password' },
          proxyJump: [],
          tags: [],
          createdAt: 1000,
          updatedAt: 1000,
        },
      ],
    }), 'utf8')

    const vault = new KeyringSecretVault(memoryKeyStore())
    const store = new HostStore(storeFile, join(dir, 'missing-ssh-config'), vault)
    const host = store.find('legacy-box')
    expect(host?.auth.password).toBe('legacy-plaintext-password')

    // File on disk should now be upgraded to version 2 with encrypted envelope
    const raw = JSON.parse(readFileSync(storeFile, 'utf8')) as {
      version: number
      hosts: Array<{ auth: { password?: unknown } }>
    }
    expect(raw.version).toBe(2)
    expect(isSecretEnvelope(raw.hosts[0]!.auth.password)).toBe(true)
  })
})
