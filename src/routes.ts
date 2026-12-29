/**
 * Every route executes remote operations and must pass the strict loopback and
 * same-origin fence (or Host connection trust when trustHostConnection is explicitly enabled).
 */

import { closeSync, createReadStream, createWriteStream, mkdirSync, openSync } from 'node:fs'
import { unlink } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join, posix } from 'node:path'
import { tmpdir } from 'node:os'
import { randomBytes } from 'node:crypto'
import { WebSocketServer } from 'ws'
import type { WebRoute, WebUpgradeRoute } from '@deepseek-ai/dsh-host-webserver'
import type { SshEngine } from './engine.ts'
import { hasClusterSelector } from './engine/cluster.ts'
import { TerminalSessionRegistry } from './engine/terminal-sessions.ts'
import { formatHostKey } from './known-hosts.ts'
import { buildBackup, importBackup, previewBackup, renderSshConfig } from './backup.ts'
import { buildAuthorizedKeysDeployCommand, generateOpenSshEd25519KeyPair } from './key-gen.ts'
import { readJsonBody, writeJson } from './http.ts'
import { isLoopbackRequest } from './loopback.ts'
import { connectionAdmits, type HostConnectionReader } from './connection-trust.ts'
import {
  SSH_API,
  type BackupConflictStrategy,
  type BackupExportOptions,
  type HostPayload,
  type KeyGenerateDeployPayload,
  type KeyGenerateDeployResult,
  type SshKeyPayload,
  type TerminalServerFrame,
} from './protocol.ts'
import type { HostStore } from './store.ts'

/** Upload and download bodies are staged to disk around SFTP transfers. */
const MAX_UPLOAD_BYTES = 4 * 1024 * 1024 * 1024
const MAX_DOWNLOAD_BYTES = MAX_UPLOAD_BYTES

/** The webserver hands over a raw upgraded socket, so terminal upgrades require real RFC 6455 framing. */
const terminalWss = new WebSocketServer({ noServer: true })


function queryParam(url: URL, name: string): string | undefined {
  const value = url.searchParams.get(name)
  return value === null ? undefined : value
}


function safeAttachmentFilename(raw: string): string {
  let clean = ''
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i)
    if (code < 0x20 || code === 0x7f || code === 0x22 || code === 0x5c) continue
    clean += raw[i]!
  }
  return clean === '' ? 'download' : clean
}


export interface SshRoutesDeps {
  store: HostStore
  engine: SshEngine
  /** Host connection trust decision, read afresh for every request. */
  connection?: HostConnectionReader
  /** Explicit opt-in to consult Host connection trust beyond strict loopback; defaults to false. */
  trustHostConnection?: () => boolean
  stagingDir?: string
  maxUploadBytes?: number
  maxDownloadBytes?: number
}


export function makeRoutes(deps: SshRoutesDeps): {
  routes: WebRoute[]
  upgrade: WebUpgradeRoute
  terminalSessions: TerminalSessionRegistry
} {
  const { store, engine } = deps
  const staging = deps.stagingDir ?? join(tmpdir(), 'dsh-ssh-uploads')
  const maxUploadBytes = deps.maxUploadBytes ?? MAX_UPLOAD_BYTES
  const maxDownloadBytes = deps.maxDownloadBytes ?? MAX_DOWNLOAD_BYTES
  // Create the staging directory before the first upload and keep in-flight transfers owner-only.
  mkdirSync(staging, { recursive: true, mode: 0o700 })

  const allowed = (req: IncomingMessage): boolean =>
    isLoopbackRequest(req)
    || (deps.trustHostConnection?.() === true && connectionAdmits(deps.connection?.(), req))

  /** Require the loopback fence (or opted-in Host connection trust), then the expected method. */
  const guard = (req: IncomingMessage, res: ServerResponse, method: string): boolean => {
    if (!allowed(req)) {
      writeJson(res, 403, { error: 'forbidden: loopback-only' })
      return false
    }
    if (req.method !== method) {
      writeJson(res, 405, { error: `method not allowed: ${req.method}` })
      return false
    }
    return true
  }

  const routes: WebRoute[] = [
    {
      kind: 'exact',
      path: SSH_API.hosts,
      handler: async (req, res) => {
        // The keyed route registry rejects duplicate paths, so dispatch HTTP methods inside one handler.
        const method = req.method ?? 'GET'
        if (!allowed(req)) {
          writeJson(res, 403, { error: 'forbidden: loopback-only' })
          return
        }
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (method === 'GET') {
          try {
            writeJson(res, 200, { hosts: store.listPanelSummaries(queryParam(url, 'query')) })
          } catch (error) {
            writeJson(res, 503, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method === 'POST') {
          const body = (await readJsonBody(req)) as Record<string, unknown> | null
          if (body === null) {
            writeJson(res, 400, { error: 'invalid JSON body' })
            return
          }
          try {
            const entry = store.create(store.resolveManagedKey(body as unknown as HostPayload))
            writeJson(res, 201, { host: store.summarizePanel(entry) })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method !== 'PATCH' && method !== 'DELETE') {
          writeJson(res, 405, { error: `method not allowed: ${method}` })
          return
        }
        const alias = queryParam(url, 'alias')
        if (alias === undefined || alias === '') {
          writeJson(res, 400, { error: 'alias query parameter is required' })
          return
        }
        if (method === 'PATCH') {
          const body = (await readJsonBody(req)) as Record<string, unknown> | null
          if (body === null) {
            writeJson(res, 400, { error: 'invalid JSON body' })
            return
          }
          try {
            const resolved = store.resolveManagedKey(body as unknown as Partial<HostPayload>)
            const entry = store.update(alias, resolved)
            // Invalidate on every resolved connection change, including managed-key auth, so stale credentials cannot serve later commands.
            const patch = resolved as Record<string, unknown>
            if (['host', 'port', 'user', 'auth', 'proxyJump', 'proxyCommand', 'forwardAgent'].some(key => patch[key] !== undefined)) {
              engine.dropAlias(alias)
            }
            writeJson(res, 200, { host: store.summarizePanel(entry) })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method === 'DELETE') {
          try {
            engine.dropAlias(alias)
            store.delete(alias)
            writeJson(res, 200, { ok: true })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        writeJson(res, 405, { error: `method not allowed: ${method}` })
      },
    },
    {
      kind: 'exact',
      path: SSH_API.keys,
      handler: async (req, res) => {
        const method = req.method ?? 'GET'
        if (!allowed(req)) {
          writeJson(res, 403, { error: 'forbidden: loopback-only' })
          return
        }
        if (method === 'GET') {
          try {
            writeJson(res, 200, { keys: store.listKeys() })
          } catch (error) {
            writeJson(res, 503, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (method === 'POST') {
          const body = (await readJsonBody(req)) as Record<string, unknown> | null
          if (body === null) {
            writeJson(res, 400, { error: 'invalid JSON body' })
            return
          }
          try {
            writeJson(res, 201, { key: store.createKey(body as SshKeyPayload) })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method !== 'PATCH' && method !== 'DELETE') {
          writeJson(res, 405, { error: `method not allowed: ${method}` })
          return
        }
        const id = queryParam(url, 'id')
        if (id === undefined || id === '') {
          writeJson(res, 400, { error: 'id query parameter is required' })
          return
        }
        if (method === 'DELETE') {
          try {
            store.deleteKey(id)
            writeJson(res, 200, { ok: true })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        const body = (await readJsonBody(req)) as Record<string, unknown> | null
        if (body === null) {
          writeJson(res, 400, { error: 'invalid JSON body' })
          return
        }
        try {
          writeJson(res, 200, { key: store.updateKey(id, body as SshKeyPayload) })
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.knownHosts,
      handler: async (req, res) => {
        const method = req.method ?? 'GET'
        if (!allowed(req)) {
          writeJson(res, 403, { error: 'forbidden: loopback-only' })
          return
        }
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (method === 'GET') {
          try {
            writeJson(res, 200, { knownHosts: engine.knownHosts.list() })
          } catch (error) {
            writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method === 'POST') {
          const body = (await readJsonBody(req, { objectOnly: true })) as Record<string, unknown> | null
          if (body === null) {
            writeJson(res, 400, { error: 'invalid JSON body' })
            return
          }
          const action = typeof body.action === 'string' ? body.action : undefined
          const hostKey = typeof body.hostKey === 'string' ? body.hostKey.trim() : ''
          const host = typeof body.host === 'string' ? body.host.trim() : ''
          const port = typeof body.port === 'number' ? body.port : undefined
          const keyType = typeof body.keyType === 'string' ? body.keyType : undefined
          const fingerprint = typeof body.fingerprint === 'string' ? body.fingerprint.trim() : ''
          try {
            if (action === 'approve' || (hostKey !== '' && host === '')) {
              if (hostKey === '') {
                writeJson(res, 400, { error: 'hostKey is required for approve' })
                return
              }
              const entry = engine.knownHosts.approve(hostKey, fingerprint !== '' ? fingerprint : undefined)
              writeJson(res, 200, { entry })
              return
            }
            if (host === '' || fingerprint === '') {
              writeJson(res, 400, { error: 'host and fingerprint are required' })
              return
            }
            const entry = engine.knownHosts.trust({
              host,
              ...(port !== undefined ? { port } : {}),
              ...(keyType !== undefined ? { keyType } : {}),
              fingerprint,
              source: 'manual',
            })
            writeJson(res, 200, { entry })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (method === 'DELETE') {
          let hostKey = queryParam(url, 'hostKey')?.trim() ?? ''
          if (hostKey === '') {
            const host = queryParam(url, 'host')?.trim() ?? ''
            if (host !== '') {
              const portRaw = queryParam(url, 'port')
              const port = portRaw !== undefined ? Number.parseInt(portRaw, 10) : 22
              if (!Number.isInteger(port) || port < 1 || port > 65535) {
                writeJson(res, 400, { error: 'invalid port query parameter' })
                return
              }
              hostKey = formatHostKey(host, port)
            }
          }
          if (hostKey === '') {
            writeJson(res, 400, { error: 'hostKey (or host) query parameter is required' })
            return
          }
          try {
            const removed = engine.knownHosts.remove(hostKey)
            writeJson(res, 200, { ok: true, removed })
          } catch (error) {
            writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        writeJson(res, 405, { error: `method not allowed: ${method}` })
      },
    },
    {
      kind: 'exact',
      path: SSH_API.importSshConfig,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        try {
          writeJson(res, 200, { result: store.importFromSshConfig() })
        } catch (error) {
          writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.test,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        const body = (await readJsonBody(req)) as Record<string, unknown> | null
        const alias = typeof body?.alias === 'string' ? body.alias : ''
        if (alias === '') {
          writeJson(res, 400, { error: 'alias is required' })
          return
        }
        try {
          writeJson(res, 200, { result: await engine.test(alias) })
        } catch (error) {
          writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.exec,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        const body = (await readJsonBody(req)) as Record<string, unknown> | null
        const alias = typeof body?.alias === 'string' ? body.alias : ''
        const command = typeof body?.command === 'string' ? body.command : ''
        if (alias === '' || command === '') {
          writeJson(res, 400, { error: 'alias and command are required' })
          return
        }
        const timeoutMs = typeof body?.timeoutMs === 'number' ? body.timeoutMs : undefined
        try {
          writeJson(res, 200, { result: await engine.exec(alias, command, timeoutMs) })
        } catch (error) {
          writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.cluster,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        const body = (await readJsonBody(req)) as Record<string, unknown> | null
        const command = typeof body?.command === 'string' ? body.command : ''
        if (command === '') {
          writeJson(res, 400, { error: 'command is required' })
          return
        }
        const aliases = Array.isArray(body?.aliases) ? body.aliases.filter((x): x is string => typeof x === 'string') : undefined
        const tags = Array.isArray(body?.tags) ? body.tags.filter((x): x is string => typeof x === 'string') : undefined
        const environment = typeof body?.environment === 'string' ? body.environment : undefined
        const timeoutMs = typeof body?.timeoutMs === 'number' ? body.timeoutMs : undefined
        const maxWorkers = typeof body?.maxWorkers === 'number' ? body.maxWorkers : undefined
        if (!hasClusterSelector({ aliases, environment, tags })) {
          writeJson(res, 400, { error: 'ssh_cluster requires aliases, environment, or tags to limit the target set' })
          return
        }
        try {
          writeJson(res, 200, { results: await engine.cluster({ command, aliases, environment, tags, timeoutMs, maxWorkers }) })
        } catch (error) {
          writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.ls,
      handler: async (req, res) => {
        if (!guard(req, res, 'GET')) return
        const url = new URL(req.url ?? '/', 'http://localhost')
        const alias = queryParam(url, 'alias')
        const path = queryParam(url, 'path') ?? '/'
        if (alias === undefined || alias === '') {
          writeJson(res, 400, { error: 'alias query parameter is required' })
          return
        }
        try {
          writeJson(res, 200, { entries: await engine.ls(alias, path) })
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.tunnel,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        const body = (await readJsonBody(req)) as Record<string, unknown> | null
        const action = typeof body?.action === 'string' ? body.action : ''
        if (action === 'list') {
          writeJson(res, 200, { tunnels: engine.listTunnels() })
          return
        }
        if (action === 'start') {
          const alias = typeof body?.alias === 'string' ? body.alias : ''
          const remotePort = typeof body?.remotePort === 'number' ? body.remotePort : undefined
          if (alias === '' || remotePort === undefined) {
            writeJson(res, 400, { error: 'alias and remotePort are required' })
            return
          }
          try {
            const tunnel = await engine.startTunnel(alias, {
              remotePort,
              remoteHost: typeof body?.remoteHost === 'string' && body.remoteHost !== '' ? body.remoteHost : undefined,
              localPort: typeof body?.localPort === 'number' ? body.localPort : undefined,
            })
            writeJson(res, 200, { tunnel })
          } catch (error) {
            writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
          }
          return
        }
        if (action === 'stop') {
          const id = typeof body?.tunnelId === 'string' ? body.tunnelId : ''
          if (id === '') {
            writeJson(res, 400, { error: 'tunnelId is required' })
            return
          }
          writeJson(res, 200, { ok: engine.stopTunnel(id) })
          return
        }
        if (action === 'stop-all') {
          const alias = typeof body?.alias === 'string' ? body.alias : undefined
          writeJson(res, 200, { stopped: engine.stopAllTunnels(alias === '' ? undefined : alias) })
          return
        }
        writeJson(res, 400, { error: `unknown action '${action}'` })
      },
    },
    {
      kind: 'exact',
      path: SSH_API.upload,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        const url = new URL(req.url ?? '/', 'http://localhost')
        const alias = queryParam(url, 'alias')
        const remotePath = queryParam(url, 'remotePath')
        if (alias === undefined || remotePath === undefined) {
          writeJson(res, 400, { error: 'alias and remotePath query parameters are required' })
          return
        }
        const declared = Number(req.headers['content-length'])
        if (Number.isFinite(declared) && declared > maxUploadBytes) {
          writeJson(res, 413, { error: 'upload body too large' })
          return
        }
        res.writeHead(200, {
          'content-type': 'application/x-ndjson; charset=utf-8',
          'cache-control': 'no-cache',
          'referrer-policy': 'no-referrer',
        })
        const emit = (line: unknown): void => {
          try { res.write(JSON.stringify(line) + '\n') } catch { /* client gone */ }
        }
        // Recreate the private staging directory if a temporary-directory sweep removed it.
        mkdirSync(staging, { recursive: true, mode: 0o700 })

        const tmp = join(staging, `upload-${randomBytes(6).toString('hex')}`)
        const sink = createWriteStream(tmp, { mode: 0o600 })
        let settled = false
        // Close the sink before unlinking; destroying it while open is pending can recreate the file after cleanup.
        const cleanup = (): void => {
          void unlink(tmp).catch(() => undefined).finally(() => {
            try { res.end() } catch { /* closed */ }
          })
        }
        // Every failure path must emit a result, end the response, and remove the staged file.
        const fail = (error: unknown): void => {
          if (settled) return
          settled = true
          emit({ type: 'result', ok: false, error: error instanceof Error ? error.message : String(error) })
          if (sink.destroyed) {
            cleanup()
          } else {
            sink.once('close', cleanup)
            try { sink.destroy() } catch { cleanup() }
          }
        }
        const done = (): void => {
          if (settled) return
          settled = true
          try { res.end() } catch { /* closed */ }
        }
        sink.on('error', (error) => fail(error))
        req.on('error', (error) => fail(error))
        req.on('aborted', () => fail('upload aborted by the client'))
        res.on('error', () => fail('response stream closed'))
        res.on('close', () => { if (!res.writableEnded) fail('connection closed') })
        // Chunked requests can bypass Content-Length, so enforce the cap on bytes as they arrive.
        let received = 0
        let capped = false
        req.on('data', (chunk: Buffer) => {
          received += chunk.byteLength
          if (received > maxUploadBytes && !capped) {
            capped = true
            fail('upload body too large')
            // Keep the socket alive through response flush, then drain the body so the client receives the result frame.
            res.on('finish', () => { try { req.destroy() } catch { /* closed */ } })
            req.resume()
          }
        })
        req.pipe(sink)
        sink.on('finish', async () => {
          if (settled) return
          emit({ type: 'progress', progress: { phase: 'connecting', file: remotePath, transferred: 0, total: 0, percent: 0 } })
          try {
            const outcome = await engine.upload(alias, tmp, remotePath, false, progress => emit({ type: 'progress', progress }))
            emit({ type: 'result', ok: true, transferredBytes: outcome.bytes })
          } catch (error) {
            emit({ type: 'result', ok: false, error: error instanceof Error ? error.message : String(error) })
          } finally {
            await unlink(tmp).catch(() => undefined)
            done()
          }
        })
      },
    },
    {
      kind: 'exact',
      path: SSH_API.download,
      handler: async (req, res) => {
        if (!guard(req, res, 'GET')) return
        const url = new URL(req.url ?? '/', 'http://localhost')
        const alias = queryParam(url, 'alias')
        const remotePath = queryParam(url, 'remotePath')
        if (alias === undefined || remotePath === undefined) {
          writeJson(res, 400, { error: 'alias and remotePath query parameters are required' })
          return
        }
        const tmp = join(staging, `download-${randomBytes(6).toString('hex')}`)
        try {
          mkdirSync(staging, { recursive: true, mode: 0o700 })
          // Exclusive 0600 pre-create prevents symlink clobber and avoids umask-default permissions from fastGet.
          closeSync(openSync(tmp, 'wx', 0o600))
          const outcome = await engine.download(alias, remotePath, tmp, undefined, maxDownloadBytes)
          if (outcome.bytes > maxDownloadBytes) {
            writeJson(res, 413, { error: `download exceeds maximum size (${maxDownloadBytes} bytes)` })
            return
          }
          if (req.destroyed || res.destroyed) return
          res.writeHead(200, {
            'content-type': 'application/octet-stream',
            'content-length': String(outcome.bytes),
            'content-disposition': `attachment; filename="${safeAttachmentFilename(posix.basename(remotePath))}"`,
            'referrer-policy': 'no-referrer',
          })
          await new Promise<void>((resolve, reject) => {
            const source = createReadStream(tmp)
            let settled = false
            const finish = (err?: unknown): void => {
              if (settled) return
              settled = true
              res.off('error', onResError)
              res.off('close', onResClose)
              if (err !== undefined) reject(err)
              else resolve()
            }
            const abortSource = (err?: unknown): void => {
              if (settled) return
              if (source.closed) {
                finish(err)
                return
              }
              source.once('close', () => { finish(err) })
              if (!source.destroyed) {
                try { source.destroy() } catch { finish(err) }
              }
            }
            const onResError = (err: Error): void => { abortSource(err) }
            const onResClose = (): void => {
              if (!res.writableEnded) abortSource()
            }
            source.on('error', (err) => { abortSource(err) })
            source.on('close', () => { finish() })
            res.on('error', onResError)
            res.on('close', onResClose)
            source.pipe(res)
          })
        } catch (error) {
          if (!res.headersSent) {
            const status = (error as NodeJS.ErrnoException | undefined)?.code === 'ERR_DOWNLOAD_TOO_LARGE' ? 413 : 400
            writeJson(res, status, { error: error instanceof Error ? error.message : String(error) })
          } else {
            // Destroy after headers so the browser does not wait forever for promised bytes.
            res.destroy()
          }
        } finally {
          await unlink(tmp).catch(() => undefined)
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.backupExport,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        res.setHeader('Cache-Control', 'no-store')
        try {
          const body = (await readJsonBody(req)) as BackupExportOptions
          if (body.format === 'ssh-config') {
            const text = renderSshConfig(store.list())
            res.writeHead(200, {
              'Content-Type': 'text/plain; charset=utf-8',
              'Content-Disposition': 'attachment; filename="ssh-config"',
              'Cache-Control': 'no-store',
            })
            res.end(text)
            return
          }
          const backup = buildBackup(store, engine.knownHosts, body)
          const stamp = new Date().toISOString().slice(0, 10)
          const suffix = backup.encrypted ? 'encrypted' : 'meta'
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': `attachment; filename="dsh-ssh-backup-${suffix}-${stamp}.dshssh.json"`,
            'Cache-Control': 'no-store',
          })
          res.end(JSON.stringify(backup, null, 2))
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.backupPreview,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        res.setHeader('Cache-Control', 'no-store')
        try {
          const body = (await readJsonBody(req, { maxBytes: 5 * 1024 * 1024 })) as { backup?: unknown; passphrase?: string } | null
          if (!body || body.backup === undefined) {
            writeJson(res, 400, { error: 'backup payload is required' })
            return
          }
          const preview = previewBackup(store, engine.knownHosts, body.backup, body.passphrase)
          writeJson(res, 200, preview)
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.backupImport,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        res.setHeader('Cache-Control', 'no-store')
        try {
          const body = (await readJsonBody(req, { maxBytes: 5 * 1024 * 1024 })) as {
            backup?: unknown
            passphrase?: string
            strategy?: BackupConflictStrategy
            overwriteKnownHosts?: boolean
          } | null
          if (!body || body.backup === undefined) {
            writeJson(res, 400, { error: 'backup payload is required' })
            return
          }
          const result = importBackup(store, engine.knownHosts, body.backup, {
            passphrase: body.passphrase,
            strategy: body.strategy,
            overwriteKnownHosts: body.overwriteKnownHosts,
          })
          // Drop pooled connections & tunnels for overwritten hosts so fresh credentials apply immediately.
          for (const alias of result.affectedAliases) {
            engine.dropAlias(alias)
          }
          writeJson(res, 200, result)
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
    {
      kind: 'exact',
      path: SSH_API.keyGenerateDeploy,
      handler: async (req, res) => {
        if (!guard(req, res, 'POST')) return
        res.setHeader('Cache-Control', 'no-store')
        try {
          const body = (await readJsonBody(req)) as KeyGenerateDeployPayload
          const alias = typeof body.alias === 'string' ? body.alias.trim() : ''
          if (!alias) {
            writeJson(res, 400, { error: 'host alias is required' })
            return
          }
          const host = store.find(alias)
          if (!host) {
            writeJson(res, 404, { error: `host '${alias}' not found` })
            return
          }
          const dateTag = new Date().toISOString().slice(0, 10)
          const comment = (typeof body.comment === 'string' && body.comment.trim() !== '')
            ? body.comment.trim()
            : `dsh-ssh-${alias}-${dateTag}`
          const keyName = (typeof body.name === 'string' && body.name.trim() !== '')
            ? body.name.trim()
            : `${alias}-ed25519-${dateTag}`

          // 1. Generate OpenSSH Ed25519 keypair in memory.
          const pair = generateOpenSshEd25519KeyPair(comment)

          // 2. Deploy public key to target host safely (idempotent, 0700/0600).
          const cmd = buildAuthorizedKeysDeployCommand(pair.publicKey)
          const execRes = await engine.exec(alias, cmd, 30_000)
          if (!execRes.success) {
            const detail = execRes.stderr.trim() || execRes.stdout.trim() || `exit code ${execRes.exitCode ?? 'unknown'}`
            writeJson(res, 502, { error: `failed to deploy public key to ${alias}: ${detail}` })
            return
          }
          const alreadyAuthorized = execRes.stdout.includes('ALREADY_PRESENT')

          // 3. Store private key encrypted in local KeyringSecretVault as a managed inline key.
          const savedKey = store.createKey({
            name: keyName,
            source: 'inline',
            privateKey: pair.privateKey,
            note: `Auto-generated & deployed to ${alias} (${pair.fingerprint})`,
          })

          // 4. Optionally switch the host to use this newly deployed key.
          let switchedHostAuth = false
          if (body.switchHostAuth !== false) {
            const resolved = store.resolveManagedKey({
              managedKeyId: savedKey.id,
              auth: { kind: 'key' as const },
            })
            store.update(alias, resolved)
            engine.dropAlias(alias)
            switchedHostAuth = true
          }

          const filename = `${alias.replace(/[^a-zA-Z0-9._-]/g, '_')}_id_ed25519`
          const response: KeyGenerateDeployResult = {
            ok: true,
            key: savedKey,
            alias,
            publicKey: pair.publicKey,
            fingerprint: pair.fingerprint,
            privateKey: pair.privateKey,
            filename,
            switchedHostAuth,
            alreadyAuthorized,
          }
          writeJson(res, 200, response)
        } catch (error) {
          writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) })
        }
      },
    },
  ]

  // Host sessions outlive their views; later sockets attach by id instead of opening another shell.
  const terminalSessions = new TerminalSessionRegistry({
    openShell: (alias, size, onKeyboardInteractive) => engine.openShell(alias, size, onKeyboardInteractive),
  })
  const upgrade: WebUpgradeRoute = {
    path: SSH_API.terminal,
    handler: (req, socket, head) => {
      if (!allowed(req)) {
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
        socket.destroy()
        return
      }
      const url = new URL(req.url ?? '/', 'http://localhost')
      const alias = queryParam(url, 'alias')
      const sessionId = queryParam(url, 'session')
      if (alias === undefined && sessionId === undefined) {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
        socket.destroy()
        return
      }
      const cols = Number.parseInt(queryParam(url, 'cols') ?? '80', 10)
      const rows = Number.parseInt(queryParam(url, 'rows') ?? '24', 10)
      const size = {
        cols: Number.isFinite(cols) ? cols : 80,
        rows: Number.isFinite(rows) ? rows : 24,
      }
      terminalWss.handleUpgrade(req, socket, head, (ws) => {
        if (sessionId !== undefined) {
          if (terminalSessions.attach(ws, sessionId, size)) return
          // Tell the view an expired session is gone so it can start a fresh connection.
          const expired: TerminalServerFrame = { type: 'exit', code: null, error: 'terminal session expired' }
          try { ws.send(JSON.stringify(expired)) } catch { /* socket raced away */ }
          try { ws.close(1000) } catch { /* already closed */ }
          return
        }
        void terminalSessions.open(ws, alias as string, size)
      })
    },
  }

  return {
    routes: routes.map((route): WebRoute => ({ ...route, auth: 'anonymous' })),
    upgrade: { ...upgrade, auth: 'anonymous' },
    terminalSessions,
  }
}
