/**
 * Pure Node.js OpenSSH Ed25519 keypair generator and safe authorized_keys deploy command builder.
 * Zero external dependencies.
 */

import { createHash, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto'

/** Encode a Buffer or UTF-8 string as an SSH uint32 length-prefixed string. */
function sshString(data: Buffer | string): Buffer {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data
  const len = Buffer.alloc(4)
  len.writeUInt32BE(buf.length, 0)
  return Buffer.concat([len, buf])
}

/** Encode an unsigned 32-bit integer in big-endian SSH wire format. */
function sshUint32(value: number): Buffer {
  const buf = Buffer.alloc(4)
  buf.writeUInt32BE(value >>> 0, 0)
  return buf
}

/**
 * Extract raw 32-byte Ed25519 public key and 32-byte private seed from Node DER exports.
 * SPKI DER for Ed25519 is 44 bytes (last 32 bytes are the raw public key).
 * PKCS8 DER for Ed25519 is 48 bytes (last 32 bytes are the raw private seed).
 */
function extractEd25519Raw(publicDer: Buffer, privateDer: Buffer): { pubRaw: Buffer; seedRaw: Buffer } {
  if (publicDer.length < 32 || privateDer.length < 32) {
    throw new Error('unexpected Ed25519 DER key length')
  }
  const pubRaw = publicDer.subarray(publicDer.length - 32)
  const seedRaw = privateDer.subarray(privateDer.length - 32)
  return { pubRaw, seedRaw }
}

/** Wrap base64 output at 70 characters per line as OpenSSH does. */
function wrapBase64(b64: string, width = 70): string {
  const lines: string[] = []
  for (let i = 0; i < b64.length; i += width) {
    lines.push(b64.slice(i, i + width))
  }
  return lines.join('\n')
}

export interface GeneratedOpenSshKeyPair {
  publicKey: string
  privateKey: string
  fingerprint: string
}

/**
 * Generate an Ed25519 keypair encoded in standard OpenSSH format.
 * Compatible directly with `ssh2`, OpenSSH `sshd`, and `~/.ssh/authorized_keys`.
 */
export function generateOpenSshEd25519KeyPair(comment: string = ''): GeneratedOpenSshKeyPair {
  const safeComment = comment.replace(/[\r\n\0]/g, '').trim().slice(0, 128)
  const { publicKey: pubObj, privateKey: privObj } = generateKeyPairSync('ed25519')
  const pubDer = pubObj.export({ type: 'spki', format: 'der' }) as Buffer
  const privDer = privObj.export({ type: 'pkcs8', format: 'der' }) as Buffer
  const { pubRaw, seedRaw } = extractEd25519Raw(pubDer, privDer)

  // Public key wire blob: string "ssh-ed25519" + string pubRaw(32)
  const pubBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(pubRaw)])
  const publicKey = safeComment === ''
    ? `ssh-ed25519 ${pubBlob.toString('base64')}`
    : `ssh-ed25519 ${pubBlob.toString('base64')} ${safeComment}`
  const fingerprint = 'SHA256:' + createHash('sha256').update(pubBlob).digest('base64').replace(/=+$/, '')

  // OpenSSH private key format v1 (unencrypted container; stored encrypted at rest by KeyringSecretVault).
  // Magic: "openssh-key-v1\0"
  const magic = Buffer.from('openssh-key-v1\0', 'ascii')
  const checkInt = randomBytes(4).readUInt32BE(0)
  // Ed25519 private key in OpenSSH is 64 bytes: seed(32) || pub(32)
  const priv64 = Buffer.concat([seedRaw, pubRaw])
  let privBlock = Buffer.concat([
    sshUint32(checkInt),
    sshUint32(checkInt),
    sshString('ssh-ed25519'),
    sshString(pubRaw),
    sshString(priv64),
    sshString(safeComment),
  ])
  // Pad to 8-byte block boundary with 1, 2, 3, ...
  const blockSize = 8
  const padLen = (blockSize - (privBlock.length % blockSize)) % blockSize
  if (padLen > 0) {
    const pad = Buffer.alloc(padLen)
    for (let i = 0; i < padLen; i += 1) pad[i] = i + 1
    privBlock = Buffer.concat([privBlock, pad])
  }
  const container = Buffer.concat([
    magic,
    sshString('none'),      // ciphername
    sshString('none'),      // kdfname
    sshString(Buffer.alloc(0)), // kdfoptions
    sshUint32(1),           // number of keys
    sshString(pubBlob),     // public key blob
    sshString(privBlock),   // private key section
  ])
  const privateKey = [
    '-----BEGIN OPENSSH PRIVATE KEY-----',
    wrapBase64(container.toString('base64')),
    '-----END OPENSSH PRIVATE KEY-----',
    '',
  ].join('\n')

  // Sanity verify via Node's KeyObject
  void createPublicKey(pubObj.export({ type: 'spki', format: 'pem' }))

  return { publicKey, privateKey, fingerprint }
}

/** Single-quote a string safely for POSIX `/bin/sh`. */
function shellSingleQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'"
}

/**
 * Build an idempotent POSIX shell command that appends `publicKey` to `~/.ssh/authorized_keys`
 * with strict `0700`/`0600` permissions. Prints `ALREADY_PRESENT` or `DEPLOYED`.
 */
export function buildAuthorizedKeysDeployCommand(publicKey: string): string {
  const cleanKey = publicKey.replace(/[\r\n\0]/g, '').trim()
  if (!cleanKey.startsWith('ssh-ed25519 ')) {
    throw new Error('only ssh-ed25519 public keys are supported for auto-deploy')
  }
  const quoted = shellSingleQuote(cleanKey)
  return [
    'umask 077',
    'mkdir -p "$HOME/.ssh"',
    'chmod 700 "$HOME/.ssh"',
    'touch "$HOME/.ssh/authorized_keys"',
    'chmod 600 "$HOME/.ssh/authorized_keys"',
    `KEY=${quoted}`,
    'if grep -qxF "$KEY" "$HOME/.ssh/authorized_keys" 2>/dev/null; then',
    '  echo ALREADY_PRESENT',
    'else',
    '  printf "\\n%s\\n" "$KEY" >> "$HOME/.ssh/authorized_keys"',
    '  echo DEPLOYED',
    'fi',
  ].join('\n')
}
