/**
 * Portable encrypted backup, export, preview, and import for SSH hosts, managed keys,
 * credentials, and known_hosts entries.
 *
 * Security model:
 * - Credential-bearing backups are ALWAYS encrypted with scrypt + AES-256-GCM (AAD-bound).
 * - Plaintext backups strip all passwords, passphrases, and inline private keys.
 * - Cross-machine imports re-encrypt secrets with the destination machine's KeyringSecretVault.
 * - Never exposed as an Agent tool.
 */

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import type { KnownHostsStore } from './known-hosts.ts'
import type {
  BackupConflictStrategy,
  BackupEncryptedBlob,
  BackupExportOptions,
  BackupFileV1,
  BackupImportResult,
  BackupPreviewItem,
  BackupPreviewResult,
  KnownHostEntry,
  SshHostEntry,
  SshKeyEntry,
} from './protocol.ts'
import { expandHome, type HostStore } from './store.ts'

const BACKUP_FORMAT = 'dsh-ssh-backup' as const
const BACKUP_VERSION = 1 as const
const BACKUP_AAD = 'dsh-ssh-backup:v1'
const SCRYPT_N = 16_384
const SCRYPT_R = 8
const SCRYPT_P = 1
const KEY_BYTES = 32
const SALT_BYTES = 16
const IV_BYTES = 12
const MIN_PASSPHRASE_LENGTH = 8

interface SecretPayload {
  hostSecrets: Record<string, { password?: string; passphrase?: string; privateKey?: string }>
  keySecrets: Record<string, { privateKey?: string; passphrase?: string }>
}

function deriveKey(passphrase: string, salt: Buffer, n = SCRYPT_N, r = SCRYPT_R, p = SCRYPT_P): Buffer {
  return scryptSync(passphrase, salt, KEY_BYTES, { N: n, r, p, maxmem: 64 * 1024 * 1024 })
}

function encryptSecrets(payload: SecretPayload, passphrase: string): BackupEncryptedBlob {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`)
  }
  const salt = randomBytes(SALT_BYTES)
  const iv = randomBytes(IV_BYTES)
  const key = deriveKey(passphrase, salt)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(Buffer.from(BACKUP_AAD, 'utf8'))
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8')
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return {
    kdf: 'scrypt',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    n: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  }
}

function decryptSecrets(blob: BackupEncryptedBlob, passphrase: string): SecretPayload {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('backup passphrase is required to decrypt credentials')
  }
  if (blob.kdf !== 'scrypt' || !blob.salt || !blob.iv || !blob.tag || !blob.ciphertext) {
    throw new Error('invalid encrypted backup payload')
  }
  const salt = Buffer.from(blob.salt, 'base64')
  const iv = Buffer.from(blob.iv, 'base64')
  const tag = Buffer.from(blob.tag, 'base64')
  const ciphertext = Buffer.from(blob.ciphertext, 'base64')
  const key = deriveKey(passphrase, salt, blob.n || SCRYPT_N, blob.r || SCRYPT_R, blob.p || SCRYPT_P)
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAAD(Buffer.from(BACKUP_AAD, 'utf8'))
  decipher.setAuthTag(tag)
  let plain: Buffer
  try {
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    throw new Error('incorrect backup passphrase or corrupted backup file')
  }
  return JSON.parse(plain.toString('utf8')) as SecretPayload
}

function stripHostSecrets(entry: SshHostEntry): SshHostEntry {
  return {
    ...entry,
    auth: {
      kind: entry.auth.kind,
      ...(entry.auth.keyPath !== undefined ? { keyPath: entry.auth.keyPath } : {}),
      ...(entry.auth.agentPath !== undefined ? { agentPath: entry.auth.agentPath } : {}),
      ...(entry.auth.managedKeyId !== undefined ? { managedKeyId: entry.auth.managedKeyId } : {}),
    },
  }
}

function stripKeySecrets(entry: SshKeyEntry): SshKeyEntry {
  return {
    ...entry,
    source: entry.source ?? (entry.path ? 'path' : 'inline'),
    ...(entry.path !== undefined ? { path: entry.path } : {}),
    privateKey: undefined,
    passphrase: undefined,
  }
}

/** Render a secret-free OpenSSH `~/.ssh/config` text representation of configured hosts. */
export function renderSshConfig(hosts: readonly SshHostEntry[]): string {
  const blocks: string[] = []
  for (const h of hosts) {
    const lines = [
      `Host ${h.alias}`,
      `  HostName ${h.host}`,
      `  User ${h.user}`,
      `  Port ${h.port}`,
    ]
    if (h.auth.kind === 'key' && h.auth.keyPath) {
      lines.push(`  IdentityFile ${h.auth.keyPath}`)
    } else if (h.auth.kind === 'agent' && h.auth.agentPath) {
      lines.push(`  IdentityAgent ${h.auth.agentPath}`)
    }
    if (h.proxyJump) lines.push(`  ProxyJump ${h.proxyJump}`)
    if (h.proxyCommand) lines.push(`  ProxyCommand ${h.proxyCommand}`)
    if (h.forwardAgent) lines.push('  ForwardAgent yes')
    blocks.push(lines.join('\n'))
  }
  return blocks.join('\n\n') + (blocks.length > 0 ? '\n' : '')
}

/** Build a portable backup JSON object from the local stores. */
export function buildBackup(
  store: HostStore,
  knownHosts: KnownHostsStore,
  options: BackupExportOptions,
): BackupFileV1 {
  const includeHosts = options.includeHosts !== false
  const includeKeys = options.includeKeys !== false
  const includeSecrets = options.includeSecrets === true
  const bundlePathKeys = includeSecrets && options.bundlePathKeys === true
  const includeKnownHosts = options.includeKnownHosts !== false

  const rawHosts = includeHosts ? store.list() : []
  const rawKeys = includeKeys ? store.listKeysWithSecrets() : []
  const rawKnown = includeKnownHosts ? knownHosts.list().filter(e => e.source !== 'ssh_known_hosts' && e.status === 'trusted') : []

  const secretPayload: SecretPayload = { hostSecrets: {}, keySecrets: {} }
  const exportedHosts: SshHostEntry[] = rawHosts.map((host) => {
    if (includeSecrets) {
      const s: { password?: string; passphrase?: string; privateKey?: string } = {}
      if (host.auth.password !== undefined) s.password = host.auth.password
      if (host.auth.passphrase !== undefined) s.passphrase = host.auth.passphrase
      if (host.auth.privateKey !== undefined) {
        s.privateKey = host.auth.privateKey
      } else if (bundlePathKeys && host.auth.kind === 'key' && host.auth.keyPath) {
        const resolved = expandHome(host.auth.keyPath)
        if (existsSync(resolved)) {
          s.privateKey = readFileSync(resolved, 'utf8')
        }
      }
      if (Object.keys(s).length > 0) secretPayload.hostSecrets[host.alias] = s
    }
    const stripped = stripHostSecrets(host)
    if (bundlePathKeys && secretPayload.hostSecrets[host.alias]?.privateKey) {
      delete stripped.auth.keyPath
    }
    return stripped
  })

  const exportedKeys: SshKeyEntry[] = rawKeys.map((key) => {
    if (includeSecrets) {
      const s: { privateKey?: string; passphrase?: string } = {}
      if (key.passphrase !== undefined) s.passphrase = key.passphrase
      if (key.privateKey !== undefined) {
        s.privateKey = key.privateKey
      } else if (bundlePathKeys && key.path) {
        const resolved = expandHome(key.path)
        if (existsSync(resolved)) {
          s.privateKey = readFileSync(resolved, 'utf8')
        }
      }
      if (Object.keys(s).length > 0) secretPayload.keySecrets[key.id] = s
    }
    const stripped = stripKeySecrets(key)
    if (bundlePathKeys && secretPayload.keySecrets[key.id]?.privateKey) {
      stripped.source = 'inline'
      delete stripped.path
    }
    return stripped
  })

  const hasSecrets = includeSecrets
  const backup: BackupFileV1 = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    exportedAt: new Date().toISOString(),
    encrypted: hasSecrets,
    included: {
      hosts: includeHosts,
      keys: includeKeys,
      secrets: hasSecrets,
      knownHosts: includeKnownHosts,
    },
    ...(includeHosts ? { hosts: exportedHosts } : {}),
    ...(includeKeys ? { keys: exportedKeys } : {}),
    ...(includeKnownHosts ? { knownHosts: rawKnown } : {}),
    ...(hasSecrets ? { secrets: encryptSecrets(secretPayload, options.passphrase ?? '') } : {}),
  }
  return backup
}

function validateBackupShape(raw: unknown): BackupFileV1 {
  if (typeof raw !== 'object' || raw === null) throw new Error('backup must be a JSON object')
  const obj = raw as Record<string, unknown>
  if (obj.format !== BACKUP_FORMAT || obj.version !== BACKUP_VERSION) {
    throw new Error('unsupported backup format or version (expected dsh-ssh-backup v1)')
  }
  if (typeof obj.included !== 'object' || obj.included === null) {
    throw new Error('backup is missing included metadata')
  }
  return raw as BackupFileV1
}

function makeUniqueName(base: string, existing: Set<string>, suffix = '-imported'): string {
  let candidate = `${base}${suffix}`
  let counter = 2
  while (existing.has(candidate)) {
    candidate = `${base}${suffix}-${counter}`
    counter += 1
  }
  return candidate
}

/** Read-only preview: validates structure, optionally decrypts secrets, and reports conflicts. */
export function previewBackup(
  store: HostStore,
  knownHosts: KnownHostsStore,
  raw: unknown,
  passphrase?: string,
): BackupPreviewResult {
  const backup = validateBackupShape(raw)
  const warnings: string[] = []
  let needsPassphrase = false
  let decrypted: SecretPayload | undefined

  if (backup.encrypted && backup.secrets) {
    if (!passphrase) {
      needsPassphrase = true
    } else {
      decrypted = decryptSecrets(backup.secrets, passphrase)
    }
  }

  const existingAliases = new Set(store.listSummaries().map(h => h.alias))
  const existingKeys = new Set(store.listKeys().map(k => k.name.toLowerCase()))
  const existingKnown = new Map<string, KnownHostEntry>()
  for (const entry of knownHosts.list()) {
    if (entry.status === 'trusted') existingKnown.set(entry.hostKey, entry)
  }

  const hosts: BackupPreviewItem[] = (backup.hosts ?? []).map((h) => {
    const conflict = existingAliases.has(h.alias)
    const hasBundledKey = decrypted?.hostSecrets[h.alias]?.privateKey !== undefined
    if (h.auth.kind === 'key' && h.auth.keyPath && !hasBundledKey && !existsSync(expandHome(h.auth.keyPath))) {
      warnings.push(`Host "${h.alias}": keyPath not found on this machine (${h.auth.keyPath})`)
    }
    return {
      id: h.alias,
      label: `${h.alias} (${h.user}@${h.host}:${h.port})`,
      conflict,
      ...(conflict ? { detail: 'alias exists' } : {}),
    }
  })

  const keys: BackupPreviewItem[] = (backup.keys ?? []).map((k) => {
    const conflict = existingKeys.has(k.name.toLowerCase())
    const hasBundled = decrypted?.keySecrets[k.id]?.privateKey !== undefined
    if ((k.source ?? 'path') === 'path' && k.path && !hasBundled && !existsSync(expandHome(k.path))) {
      warnings.push(`Key "${k.name}": path not found on this machine (${k.path})`)
    }
    return {
      id: k.id,
      label: `${k.name} (${k.source ?? 'path'})`,
      conflict,
      ...(conflict ? { detail: 'key name exists' } : {}),
    }
  })

  const knownHostItems: Array<BackupPreviewItem & { mismatch?: boolean }> = (backup.knownHosts ?? []).map((e) => {
    const current = existingKnown.get(e.hostKey)
    const conflict = current !== undefined
    const mismatch = current !== undefined && current.fingerprint !== e.fingerprint
    if (mismatch) {
      warnings.push(`Host key mismatch for ${e.hostKey}: existing ${current.fingerprint} vs backup ${e.fingerprint}`)
    }
    return {
      id: e.hostKey,
      label: `${e.hostKey} (${e.keyType})`,
      conflict,
      mismatch,
      ...(mismatch ? { detail: 'fingerprint mismatch' } : conflict ? { detail: 'already trusted' } : {}),
    }
  })

  return {
    encrypted: backup.encrypted,
    needsPassphrase,
    included: backup.included,
    exportedAt: backup.exportedAt,
    hosts,
    keys,
    knownHosts: knownHostItems,
    warnings,
  }
}

/** Import backup into local stores with conflict strategy, auto `.bak` backup, and local re-encryption. */
export function importBackup(
  store: HostStore,
  knownHosts: KnownHostsStore,
  raw: unknown,
  options: {
    passphrase?: string
    strategy?: BackupConflictStrategy
    overwriteKnownHosts?: boolean
  },
): BackupImportResult {
  const backup = validateBackupShape(raw)
  const strategy: BackupConflictStrategy = options.strategy ?? 'skip'
  const overwriteKnownHosts = options.overwriteKnownHosts === true

  let decrypted: SecretPayload | undefined
  if (backup.encrypted && backup.secrets) {
    decrypted = decryptSecrets(backup.secrets, options.passphrase ?? '')
  }

  const backupPath = store.createLocalBackup()
  const affectedAliases: string[] = []
  const keyResult = { added: 0, overwritten: 0, renamed: 0, skipped: 0 }
  const hostResult = { added: 0, overwritten: 0, renamed: 0, skipped: 0 }
  const knownResult = { added: 0, overwritten: 0, skipped: 0, mismatchBlocked: 0 }

  // Map old managed key ids -> new local managed key ids so hosts keep pointing at the right key.
  const keyIdMap = new Map<string, string>()
  // Track inline key material so hosts referencing a bundled managed key get resolved immediately without stale keyPath.
  const inlineKeyMaterial = new Map<string, { privateKey: string; passphrase?: string }>()

  if (backup.keys && backup.keys.length > 0) {
    const currentKeys = store.listKeys()
    const keyByName = new Map(currentKeys.map(k => [k.name.toLowerCase(), k]))
    const takenNames = new Set(currentKeys.map(k => k.name))

    for (const item of backup.keys) {
      const secret = decrypted?.keySecrets[item.id]
      const privateKey = secret?.privateKey
      const passphrase = secret?.passphrase
      const source = privateKey !== undefined ? 'inline' : (item.source ?? 'path')
      if (source === 'inline' && !privateKey) {
        keyResult.skipped += 1
        continue
      }
      const existing = keyByName.get(item.name.toLowerCase())
      if (existing) {
        if (strategy === 'skip') {
          keyIdMap.set(item.id, existing.id)
          keyResult.skipped += 1
          continue
        }
        if (strategy === 'overwrite') {
          const updated = store.updateKey(existing.id, {
            name: item.name,
            source,
            ...(source === 'path' ? { path: item.path } : { privateKey }),
            passphrase: passphrase ?? '',
            note: item.note,
          })
          keyIdMap.set(item.id, updated.id)
          if (source === 'inline' && privateKey) inlineKeyMaterial.set(updated.id, { privateKey, passphrase })
          keyResult.overwritten += 1
          continue
        }
        // rename
        const newName = makeUniqueName(item.name, takenNames)
        takenNames.add(newName)
        const created = store.createKey({
          name: newName,
          source,
          ...(source === 'path' ? { path: item.path } : { privateKey }),
          passphrase,
          note: item.note,
        })
        keyIdMap.set(item.id, created.id)
        if (source === 'inline' && privateKey) inlineKeyMaterial.set(created.id, { privateKey, passphrase })
        keyResult.renamed += 1
        continue
      }
      takenNames.add(item.name)
      const created = store.createKey({
        name: item.name,
        source,
        ...(source === 'path' ? { path: item.path } : { privateKey }),
        passphrase,
        note: item.note,
      })
      keyIdMap.set(item.id, created.id)
      if (source === 'inline' && privateKey) inlineKeyMaterial.set(created.id, { privateKey, passphrase })
      keyResult.added += 1
    }
  }

  // Also include existing local inline managed keys so hosts referencing them during skip-strategy stay valid.
  for (const localKey of store.listKeysWithSecrets()) {
    if (localKey.source === 'inline' && localKey.privateKey && !inlineKeyMaterial.has(localKey.id)) {
      inlineKeyMaterial.set(localKey.id, { privateKey: localKey.privateKey, passphrase: localKey.passphrase })
    }
  }

  if (backup.hosts && backup.hosts.length > 0) {
    const existingAliases = new Set(store.listSummaries().map(h => h.alias))
    for (const h of backup.hosts) {
      const secret = decrypted?.hostSecrets[h.alias]
      const mappedManagedKeyId = h.auth.managedKeyId ? (keyIdMap.get(h.auth.managedKeyId) ?? h.auth.managedKeyId) : undefined
      const managedInline = mappedManagedKeyId ? inlineKeyMaterial.get(mappedManagedKeyId) : undefined
      const resolvedPrivateKey = h.auth.kind === 'key' ? (secret?.privateKey ?? managedInline?.privateKey) : undefined
      const resolvedPassphrase = h.auth.kind === 'key' ? (secret?.passphrase ?? managedInline?.passphrase) : undefined
      const auth = {
        kind: h.auth.kind,
        // Drop stale machine-specific keyPath whenever inline privateKey material is present.
        ...(h.auth.kind === 'key' && !resolvedPrivateKey && h.auth.keyPath ? { keyPath: h.auth.keyPath } : {}),
        ...(h.auth.kind === 'key' && resolvedPrivateKey ? { privateKey: resolvedPrivateKey } : {}),
        ...(h.auth.kind === 'key' && resolvedPassphrase ? { passphrase: resolvedPassphrase } : {}),
        ...(h.auth.kind === 'key' && mappedManagedKeyId ? { managedKeyId: mappedManagedKeyId } : {}),
        ...(h.auth.kind === 'password' && secret?.password ? { password: secret.password } : {}),
        ...(h.auth.kind === 'agent' && h.auth.agentPath ? { agentPath: h.auth.agentPath } : {}),
      }
      const payload = {
        alias: h.alias,
        host: h.host,
        port: h.port,
        user: h.user,
        auth,
        description: h.description,
        tags: h.tags,
        environment: h.environment,
        proxyJump: h.proxyJump,
        proxyCommand: h.proxyCommand,
        forwardAgent: h.forwardAgent,
      }

      if (existingAliases.has(h.alias)) {
        if (strategy === 'skip') {
          hostResult.skipped += 1
          continue
        }
        if (strategy === 'overwrite') {
          store.update(h.alias, payload)
          affectedAliases.push(h.alias)
          hostResult.overwritten += 1
          continue
        }
        // rename
        const newAlias = makeUniqueName(h.alias, existingAliases)
        existingAliases.add(newAlias)
        store.create({ ...payload, alias: newAlias })
        hostResult.renamed += 1
        continue
      }
      existingAliases.add(h.alias)
      store.create(payload)
      hostResult.added += 1
    }
  }

  if (backup.knownHosts && backup.knownHosts.length > 0) {
    const existingMap = new Map(knownHosts.list().map(e => [e.hostKey, e]))
    for (const e of backup.knownHosts) {
      const current = existingMap.get(e.hostKey)
      if (!current) {
        knownHosts.trust({ host: e.host, port: e.port, keyType: e.keyType, fingerprint: e.fingerprint, source: e.source === 'tofu' ? 'tofu' : 'manual' })
        knownResult.added += 1
        continue
      }
      if (current.fingerprint === e.fingerprint) {
        knownResult.skipped += 1
        continue
      }
      // Mismatched fingerprint: block by default to prevent known_hosts poisoning.
      if (!overwriteKnownHosts) {
        knownResult.mismatchBlocked += 1
        continue
      }
      knownHosts.trust({ host: e.host, port: e.port, keyType: e.keyType, fingerprint: e.fingerprint, source: e.source === 'tofu' ? 'tofu' : 'manual' })
      knownResult.overwritten += 1
    }
  }

  return {
    ok: true,
    ...(backupPath !== undefined ? { backupPath } : {}),
    hosts: hostResult,
    keys: keyResult,
    knownHosts: knownResult,
    affectedAliases,
  }
}
