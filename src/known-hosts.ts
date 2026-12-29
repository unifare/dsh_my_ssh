/**
 * SSH host key verification against `~/.ssh/known_hosts` and `$DSH_HOME/dsh-ssh-known-hosts.json`.
 * Computes OpenSSH SHA256 fingerprints, enforces `tofu` / `strict` / `off` policies,
 * records pending/trusted entries for UI management, and ALWAYS rejects changed/revoked keys.
 */

import { createHash, createHmac, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { dshHome } from './dsh-home.ts'
import type { HostKeyPolicy, KnownHostEntry, KnownHostSource } from './protocol.ts'

const FORMAT_VERSION = 1

export function knownHostsStorePath(): string {
  return join(dshHome(), 'dsh-ssh-known-hosts.json')
}

export function sshKnownHostsPath(): string {
  return join(homedir(), '.ssh', 'known_hosts')
}

/** Canonical host key identifier matching OpenSSH (`host` for port 22, `[host]:port` otherwise). */
export function formatHostKey(host: string, port: number = 22): string {
  const normalizedHost = host.trim().toLowerCase()
  return port === 22 ? normalizedHost : `[${normalizedHost}]:${port}`
}

/** Compute OpenSSH-compatible SHA256 fingerprint (`SHA256:<base64 without trailing '='>`). */
export function computeHostKeyFingerprint(key: Buffer): string {
  return 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '')
}

/** Parse the SSH wire-format key algorithm name (e.g. `ssh-ed25519`, `ssh-rsa`). */
export function parseHostKeyType(key: Buffer): string {
  if (key.length < 4) return 'unknown'
  const len = key.readUInt32BE(0)
  if (len <= 0 || len > 128 || 4 + len > key.length) return 'unknown'
  const name = key.subarray(4, 4 + len).toString('utf8')
  return /^[\x21-\x7e]+$/.test(name) ? name : 'unknown'
}

export interface KnownHostVerifyResult {
  ok: boolean
  reason: 'trusted' | 'tofu-trusted' | 'policy-off' | 'unknown' | 'mismatch' | 'revoked'
  hostKey: string
  keyType: string
  fingerprint: string
  expectedFingerprint?: string
  error?: string
}

interface KnownHostsFile {
  version: number
  entries: KnownHostEntry[]
}

interface ParsedSshKnownHostLine {
  marker?: string
  patterns: string[]
  keyType: string
  fingerprint: string
}

function matchHashedPattern(pattern: string, target: string): boolean {
  // OpenSSH hashed known_hosts format: |1|<base64-salt>|<base64-hmac-sha1>
  if (!pattern.startsWith('|1|')) return false
  const parts = pattern.slice(3).split('|')
  if (parts.length !== 2) return false
  const [saltB64, hashB64] = parts
  if (!saltB64 || !hashB64) return false
  try {
    const salt = Buffer.from(saltB64, 'base64')
    const actual = createHmac('sha1', salt).update(target, 'utf8').digest('base64')
    return actual === hashB64
  } catch {
    return false
  }
}

function matchSshKnownHostPatterns(patterns: string[], host: string, port: number): boolean {
  const canonical = formatHostKey(host, port)
  const bare = host.trim().toLowerCase()
  for (const rawPattern of patterns) {
    if (rawPattern.startsWith('!')) continue
    if (rawPattern.startsWith('|1|')) {
      if (matchHashedPattern(rawPattern, canonical)) return true
      continue
    }
    const lower = rawPattern.toLowerCase()
    if (lower === canonical) return true
    if (port === 22 && lower === bare) return true
  }
  return false
}

function parseSshKnownHostsFile(filePath: string): ParsedSshKnownHostLine[] {
  if (!existsSync(filePath)) return []
  let content: string
  try {
    content = readFileSync(filePath, 'utf8')
  } catch {
    return []
  }
  const lines: ParsedSshKnownHostLine[] = []
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (trimmed === '' || trimmed.startsWith('#')) continue
    const tokens = trimmed.split(/\s+/)
    let idx = 0
    let marker: string | undefined
    if (tokens[0]?.startsWith('@')) {
      marker = tokens[0].toLowerCase()
      idx = 1
    }
    const hostField = tokens[idx]
    const keyType = tokens[idx + 1]
    const keyBase64 = tokens[idx + 2]
    if (!hostField || !keyType || !keyBase64) continue
    try {
      const keyBuf = Buffer.from(keyBase64, 'base64')
      if (keyBuf.length === 0) continue
      lines.push({
        marker,
        patterns: hostField.split(',').filter(Boolean),
        keyType,
        fingerprint: computeHostKeyFingerprint(keyBuf),
      })
    } catch {
      continue
    }
  }
  return lines
}

function isKnownHostEntry(value: unknown): value is KnownHostEntry {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const e = value as Record<string, unknown>
  return typeof e.hostKey === 'string' && e.hostKey !== ''
    && typeof e.host === 'string' && e.host !== ''
    && typeof e.port === 'number' && Number.isInteger(e.port) && e.port >= 1 && e.port <= 65535
    && typeof e.keyType === 'string'
    && typeof e.fingerprint === 'string' && e.fingerprint !== ''
    && (e.status === 'trusted' || e.status === 'pending')
    && (e.source === 'tofu' || e.source === 'manual' || e.source === 'ssh_known_hosts')
    && typeof e.addedAt === 'number'
    && typeof e.updatedAt === 'number'
}

export class KnownHostsStore {
  readonly path: string
  private readonly sshKnownHostsOverride: string | undefined

  constructor(path?: string, sshKnownHostsOverride?: string) {
    this.path = resolve(path ?? knownHostsStorePath())
    this.sshKnownHostsOverride = sshKnownHostsOverride
  }

  list(): KnownHostEntry[] {
    return [...this.load().entries]
  }

  find(hostKey: string): KnownHostEntry | undefined {
    const normalized = hostKey.trim().toLowerCase()
    return this.load().entries.find(entry => entry.hostKey.toLowerCase() === normalized)
  }

  /** Add or update a trusted host key entry. */
  trust(input: {
    host: string
    port?: number
    keyType?: string
    fingerprint: string
    source?: KnownHostSource
  }): KnownHostEntry {
    const host = input.host.trim()
    if (host === '') throw new Error('host is required')
    const port = input.port ?? 22
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('port must be an integer in 1..65535')
    const fingerprint = input.fingerprint.trim()
    if (fingerprint === '') throw new Error('fingerprint is required')

    const hostKey = formatHostKey(host, port)
    const file = this.load()
    const now = Date.now()
    const existingIndex = file.entries.findIndex(e => e.hostKey === hostKey)
    const entry: KnownHostEntry = {
      hostKey,
      host,
      port,
      keyType: input.keyType?.trim() || 'unknown',
      fingerprint,
      status: 'trusted',
      source: input.source ?? 'manual',
      addedAt: existingIndex >= 0 ? file.entries[existingIndex]!.addedAt : now,
      updatedAt: now,
    }
    const entries = existingIndex >= 0
      ? file.entries.map((e, i) => (i === existingIndex ? entry : e))
      : [...file.entries, entry]
    this.save({ version: FORMAT_VERSION, entries })
    return entry
  }

  /** Approve a pending host key entry (optionally verifying its fingerprint). */
  approve(hostKey: string, expectedFingerprint?: string): KnownHostEntry {
    const normalized = hostKey.trim().toLowerCase()
    const file = this.load()
    const index = file.entries.findIndex(e => e.hostKey.toLowerCase() === normalized)
    if (index < 0) throw new Error(`known host '${hostKey}' not found`)
    const existing = file.entries[index]!
    if (expectedFingerprint !== undefined && existing.fingerprint !== expectedFingerprint.trim()) {
      throw new Error(`fingerprint mismatch for '${hostKey}': expected ${existing.fingerprint}, got ${expectedFingerprint}`)
    }
    const updated: KnownHostEntry = {
      ...existing,
      status: 'trusted',
      updatedAt: Date.now(),
    }
    const entries = file.entries.map((e, i) => (i === index ? updated : e))
    this.save({ version: FORMAT_VERSION, entries })
    return updated
  }

  /** Remove a known host entry by hostKey. */
  remove(hostKey: string): boolean {
    const normalized = hostKey.trim().toLowerCase()
    const file = this.load()
    const next = file.entries.filter(e => e.hostKey.toLowerCase() !== normalized)
    if (next.length === file.entries.length) return false
    this.save({ version: FORMAT_VERSION, entries: next })
    return true
  }

  /**
   * Verify a server's raw SSH public key against `~/.ssh/known_hosts` and
   * `$DSH_HOME/dsh-ssh-known-hosts.json`.
   *
   * - ALWAYS rejects `@revoked` keys and changed/mismatched keys.
   * - `tofu`: trusts and persists unknown keys on first use.
   * - `strict`: records unknown keys as `pending` for UI approval and rejects the connection.
   * - `off`: allows unknown keys (still rejects mismatched/revoked keys).
   */
  verify(host: string, port: number, key: Buffer, policy: HostKeyPolicy = 'tofu'): KnownHostVerifyResult {
    const hostKey = formatHostKey(host, port)
    const keyType = parseHostKeyType(key)
    const fingerprint = computeHostKeyFingerprint(key)

    // 1. Check ~/.ssh/known_hosts for @revoked first, and collect matching host lines.
    const systemLines = parseSshKnownHostsFile(this.sshKnownHostsOverride ?? sshKnownHostsPath())
    const matchingSystemLines: ParsedSshKnownHostLine[] = []
    for (const line of systemLines) {
      if (!matchSshKnownHostPatterns(line.patterns, host, port)) continue
      if (line.marker === '@revoked' && line.fingerprint === fingerprint) {
        return {
          ok: false,
          reason: 'revoked',
          hostKey,
          keyType,
          fingerprint,
          error: `SSH host key for ${hostKey} is revoked (${keyType} ${fingerprint}).`,
        }
      }
      if (line.marker === undefined) {
        matchingSystemLines.push(line)
      }
    }

    // 2. Check managed store ($DSH_HOME/dsh-ssh-known-hosts.json) for trusted entries.
    const file = this.load()
    const existing = file.entries.find(e => e.hostKey === hostKey)
    if (existing !== undefined && existing.status === 'trusted') {
      if (existing.fingerprint === fingerprint) {
        return { ok: true, reason: 'trusted', hostKey, keyType, fingerprint }
      }
      return {
        ok: false,
        reason: 'mismatch',
        hostKey,
        keyType,
        fingerprint,
        expectedFingerprint: existing.fingerprint,
        error: `SSH host key verification failed for ${hostKey}: REMOTE HOST IDENTIFICATION HAS CHANGED! Expected ${existing.fingerprint}, got ${fingerprint}.`,
      }
    }

    // 3. Check ~/.ssh/known_hosts non-revoked entries for this host.
    if (matchingSystemLines.length > 0) {
      if (matchingSystemLines.some(line => line.fingerprint === fingerprint)) {
        return { ok: true, reason: 'trusted', hostKey, keyType, fingerprint }
      }
      const expected = matchingSystemLines[0]!.fingerprint
      return {
        ok: false,
        reason: 'mismatch',
        hostKey,
        keyType,
        fingerprint,
        expectedFingerprint: expected,
        error: `SSH host key verification failed for ${hostKey}: REMOTE HOST IDENTIFICATION HAS CHANGED! Expected ${expected} (from ~/.ssh/known_hosts), got ${fingerprint}.`,
      }
    }

    // 4. Unknown host key: apply configured policy.
    if (policy === 'off') {
      return { ok: true, reason: 'policy-off', hostKey, keyType, fingerprint }
    }

    const now = Date.now()
    if (policy === 'tofu') {
      const entry: KnownHostEntry = {
        hostKey,
        host: host.trim(),
        port,
        keyType,
        fingerprint,
        status: 'trusted',
        source: 'tofu',
        addedAt: existing?.addedAt ?? now,
        updatedAt: now,
      }
      const entries = existing !== undefined
        ? file.entries.map(e => (e.hostKey === hostKey ? entry : e))
        : [...file.entries, entry]
      this.save({ version: FORMAT_VERSION, entries })
      return { ok: true, reason: 'tofu-trusted', hostKey, keyType, fingerprint }
    }

    // policy === 'strict': record as pending so UI can inspect and approve it, then reject.
    const pendingEntry: KnownHostEntry = {
      hostKey,
      host: host.trim(),
      port,
      keyType,
      fingerprint,
      status: 'pending',
      source: 'manual',
      addedAt: existing?.addedAt ?? now,
      updatedAt: now,
    }
    const entries = existing !== undefined
      ? file.entries.map(e => (e.hostKey === hostKey ? pendingEntry : e))
      : [...file.entries, pendingEntry]
    this.save({ version: FORMAT_VERSION, entries })
    return {
      ok: false,
      reason: 'unknown',
      hostKey,
      keyType,
      fingerprint,
      error: `SSH host key for ${hostKey} is not trusted (${keyType} ${fingerprint}). Approve this fingerprint in Known Hosts to connect.`,
    }
  }

  private load(): KnownHostsFile {
    if (!existsSync(this.path)) return { version: FORMAT_VERSION, entries: [] }
    try {
      const parsed = JSON.parse(readFileSync(this.path, 'utf8')) as Partial<KnownHostsFile>
      if (typeof parsed !== 'object' || parsed === null || !Array.isArray(parsed.entries)) {
        return { version: FORMAT_VERSION, entries: [] }
      }
      return {
        version: FORMAT_VERSION,
        entries: parsed.entries.filter(isKnownHostEntry),
      }
    } catch {
      return { version: FORMAT_VERSION, entries: [] }
    }
  }

  private save(file: KnownHostsFile): void {
    const dir = dirname(this.path)
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 })
    const tmp = `${this.path}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`
    try {
      writeFileSync(tmp, JSON.stringify(file, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 })
      renameSync(tmp, this.path)
    } catch (error) {
      try { unlinkSync(tmp) } catch { /* best effort */ }
      throw error
    }
  }
}
