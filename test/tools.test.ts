import { mkdtempSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import type { SshEngine } from '../src/engine.ts'
import type { HostStore } from '../src/store.ts'
import { redactSecrets, sshExecTool, sshUploadTool, validateLocalTransferPath } from '../src/tools.ts'

const tempDirs: string[] = []
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-ssh-test-tools-'))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe('tools.ts path validation & secret redaction', () => {
  it('blocks sensitive directories (~/.ssh, ~/.dsh, system dirs) and enforces localTransferRoots', () => {
    expect(() => validateLocalTransferPath(join(homedir(), '.ssh', 'id_ed25519'))).toThrow(/sensitive or system/)
    expect(() => validateLocalTransferPath(join(homedir(), '.dsh', 'dsh-ssh.json'))).toThrow(/sensitive or system/)
    expect(() => validateLocalTransferPath('relative/path.txt')).toThrow(/absolute path/)

    if (process.platform === 'win32') {
      expect(() => validateLocalTransferPath('\\\\fileserver\\share\\secret.txt')).toThrow(/UNC/)
      expect(() => validateLocalTransferPath('C:\\Windows\\System32\\drivers\\etc\\hosts')).toThrow(/sensitive or system/)
    } else {
      expect(() => validateLocalTransferPath('/etc/shadow')).toThrow(/sensitive or system/)
    }

    const dir = makeTempDir()
    const allowedFile = join(dir, 'artifact.tar.gz')
    expect(validateLocalTransferPath(allowedFile, [dir])).toBe(allowedFile)

    const outsideFile = join(tmpdir(), 'outside.txt')
    expect(() => validateLocalTransferPath(outsideFile, [dir])).toThrow(/outside configured localTransferRoots/)
  })

  it('redacts private keys, tokens, URL credentials, and secret env vars', () => {
    const raw = [
      '-----BEGIN OPENSSH PRIVATE KEY-----',
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=',
      '-----END OPENSSH PRIVATE KEY-----',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def',
      'GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234',
      'OPENAI_API_KEY=sk-1234567890abcdef1234567890abcdef',
      'AWS=AKIAIOSFODNN7EXAMPLE',
      'DATABASE_URL=postgres://admin:s3cr3tPass@db.internal:5432/app',
      'DB_PASSWORD="my-secret-password"',
    ].join('\n')

    const redacted = redactSecrets(raw)
    expect(redacted).not.toContain('b3BlbnNzaC1rZXktdjE')
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9')
    expect(redacted).not.toContain('ghp_1234567890')
    expect(redacted).not.toContain('sk-1234567890')
    expect(redacted).not.toContain('AKIAIOSFODNN7EXAMPLE')
    expect(redacted).not.toContain('s3cr3tPass')
    expect(redacted).not.toContain('my-secret-password')
    expect(redacted).toContain('[REDACTED PRIVATE KEY]')
    expect(redacted).toContain('Bearer [REDACTED]')
  })

  it('ssh_exec redacts stdout/stderr when shouldRedact is true and ssh_upload blocks ~/.ssh', async () => {
    const mockEngine = {
      exec: async () => ({
        success: true,
        exitCode: 0,
        timedOut: false,
        stdout: 'API_KEY=supersecretvalue123\n',
        stderr: 'Authorization: Bearer my-secret-token\n',
        durationMs: 5,
        truncated: false,
      }),
    } as unknown as SshEngine

    const execTool = sshExecTool(mockEngine, { shouldRedact: () => true })
    const execResult = await execTool.execute(
      { alias: 'prod', command: 'env' },
      { signal: new AbortController().signal } as never,
    ) as { success: boolean; stdout: string; stderr: string }
    expect(execResult.success).toBe(true)
    expect(execResult.stdout).not.toContain('supersecretvalue123')
    expect(execResult.stderr).not.toContain('my-secret-token')

    const uploadTool = sshUploadTool(mockEngine)
    const uploadResult = await uploadTool.execute(
      {
        alias: 'prod',
        localPath: join(homedir(), '.ssh', 'id_rsa'),
        remotePath: '/tmp/id_rsa',
      },
      { signal: new AbortController().signal } as never,
    ) as { ok: boolean; error?: string }
    expect(uploadResult.ok).toBe(false)
    expect(uploadResult.error).toMatch(/sensitive or system/)
  })
})
