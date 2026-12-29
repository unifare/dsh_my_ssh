import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { buildBackup, importBackup, previewBackup, renderSshConfig } from '../src/backup.ts'
import { buildAuthorizedKeysDeployCommand, generateOpenSshEd25519KeyPair } from '../src/key-gen.ts'
import { KnownHostsStore } from '../src/known-hosts.ts'
import type { SecretKeyStore } from '../src/secret-vault.ts'
import { KeyringSecretVault } from '../src/secret-vault.ts'
import { HostStore } from '../src/store.ts'

function memoryKeyStore(): SecretKeyStore {
  let value: string | null = null
  return {
    read: () => value,
    write: (next) => { value = next },
  }
}

describe('backup & export/import', () => {
  let dir: string
  let storeA: HostStore
  let knownA: KnownHostsStore
  let storeB: HostStore
  let knownB: KnownHostsStore

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'dsh-ssh-backup-'))
    storeA = new HostStore(join(dir, 'a-ssh.json'), undefined, new KeyringSecretVault(memoryKeyStore()))
    knownA = new KnownHostsStore(join(dir, 'a-known.json'), join(dir, 'a-none'))
    storeB = new HostStore(join(dir, 'b-ssh.json'), undefined, new KeyringSecretVault(memoryKeyStore()))
    knownB = new KnownHostsStore(join(dir, 'b-known.json'), join(dir, 'b-none'))

    storeA.create({
      alias: 'prod',
      host: '10.0.0.1',
      port: 22,
      user: 'root',
      auth: { kind: 'password', password: 'super-secret-password-123' },
      tags: ['web'],
    })
    knownA.trust({ host: '10.0.0.1', port: 22, keyType: 'ssh-ed25519', fingerprint: 'SHA256:abcdef1234567890' })
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('exports metadata-only backup with zero plaintext secrets', () => {
    const backup = buildBackup(storeA, knownA, {
      includeHosts: true,
      includeKeys: true,
      includeKnownHosts: true,
      includeSecrets: false,
    })
    expect(backup.encrypted).toBe(false)
    expect(backup.secrets).toBeUndefined()
    expect(JSON.stringify(backup)).not.toContain('super-secret-password-123')
  })

  it('enforces passphrase length >= 8 for credential backups', () => {
    expect(() => buildBackup(storeA, knownA, {
      includeHosts: true,
      includeSecrets: true,
      passphrase: 'short',
    })).toThrow(/at least 8 characters/)
  })

  it('round-trips encrypted backup across distinct keychain vaults and blocks mismatched known_hosts', () => {
    const backup = buildBackup(storeA, knownA, {
      includeHosts: true,
      includeKeys: true,
      includeKnownHosts: true,
      includeSecrets: true,
      passphrase: 'correct-horse-battery',
    })
    expect(backup.encrypted).toBe(true)
    expect(JSON.stringify(backup)).not.toContain('super-secret-password-123')

    // Preview without passphrase signals needsPassphrase
    const locked = previewBackup(storeB, knownB, backup)
    expect(locked.needsPassphrase).toBe(true)

    // Wrong passphrase fails loudly
    expect(() => previewBackup(storeB, knownB, backup, 'wrong-passphrase')).toThrow(/incorrect backup passphrase/)

    // Pre-seed conflicting fingerprint on destination machine
    knownB.trust({ host: '10.0.0.1', port: 22, keyType: 'ssh-ed25519', fingerprint: 'SHA256:different-existing-fp' })

    const preview = previewBackup(storeB, knownB, backup, 'correct-horse-battery')
    expect(preview.needsPassphrase).toBe(false)
    expect(preview.hosts).toHaveLength(1)
    expect(preview.knownHosts[0]?.mismatch).toBe(true)

    const result = importBackup(storeB, knownB, backup, {
      passphrase: 'correct-horse-battery',
      strategy: 'skip',
      overwriteKnownHosts: false,
    })
    expect(result.hosts.added).toBe(1)
    expect(result.knownHosts.mismatchBlocked).toBe(1)
    expect(storeB.find('prod')?.auth.password).toBe('super-secret-password-123')
  })

  it('renders secret-free OpenSSH config text', () => {
    const cfg = renderSshConfig(storeA.list())
    expect(cfg).toContain('Host prod')
    expect(cfg).toContain('HostName 10.0.0.1')
    expect(cfg).not.toContain('super-secret-password-123')
  })
})

describe('key generation & deploy command', () => {
  it('generates valid OpenSSH Ed25519 keypair with SHA256 fingerprint', () => {
    const pair = generateOpenSshEd25519KeyPair('test-comment')
    expect(pair.publicKey.startsWith('ssh-ed25519 ')).toBe(true)
    expect(pair.publicKey.endsWith(' test-comment')).toBe(true)
    expect(pair.privateKey).toContain('-----BEGIN OPENSSH PRIVATE KEY-----')
    expect(pair.privateKey).toContain('-----END OPENSSH PRIVATE KEY-----')
    expect(pair.fingerprint.startsWith('SHA256:')).toBe(true)
  })

  it('builds safe idempotent authorized_keys deploy command', () => {
    const pair = generateOpenSshEd25519KeyPair("a'b")
    const cmd = buildAuthorizedKeysDeployCommand(pair.publicKey)
    expect(cmd).toContain('chmod 700 "$HOME/.ssh"')
    expect(cmd).toContain('chmod 600 "$HOME/.ssh/authorized_keys"')
    expect(cmd).toContain('grep -qxF')
    expect(cmd).toContain('ALREADY_PRESENT')
    expect(cmd).toContain('DEPLOYED')
  })
})
