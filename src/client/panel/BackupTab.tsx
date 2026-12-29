/** Portable encrypted backup export and two-step preview -> import UI. */
import { useRef, useState } from 'react'
import type { SshApi } from '../api.ts'
import type { BackupConflictStrategy, BackupImportResult, BackupPreviewResult } from '../../protocol.ts'
import { errorMessage, tt } from './helpers.ts'
import css from './panel.module.css'

export interface BackupTabProps {
  api: SshApi
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => { URL.revokeObjectURL(url) }, 1000)
}

export function BackupTab({ api }: BackupTabProps) {
  // Export state
  const [includeHosts, setIncludeHosts] = useState(true)
  const [includeKeys, setIncludeKeys] = useState(true)
  const [includeKnownHosts, setIncludeKnownHosts] = useState(true)
  const [includeSecrets, setIncludeSecrets] = useState(false)
  const [bundlePathKeys, setBundlePathKeys] = useState(false)
  const [exportPassphrase, setExportPassphrase] = useState('')
  const [exporting, setExporting] = useState(false)
  const [exportMsg, setExportMsg] = useState<string | null>(null)
  const [exportError, setExportError] = useState<string | null>(null)

  // Import state
  const fileRef = useRef<HTMLInputElement | null>(null)
  const [importRaw, setImportRaw] = useState<unknown | null>(null)
  const [importFilename, setImportFilename] = useState('')
  const [importPassphrase, setImportPassphrase] = useState('')
  const [preview, setPreview] = useState<BackupPreviewResult | null>(null)
  const [strategy, setStrategy] = useState<BackupConflictStrategy>('skip')
  const [overwriteKnownHosts, setOverwriteKnownHosts] = useState(false)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<BackupImportResult | null>(null)
  const [importError, setImportError] = useState<string | null>(null)

  const handleExport = async (format: 'backup' | 'ssh-config'): Promise<void> => {
    setExportError(null)
    setExportMsg(null)
    if (format === 'backup' && includeSecrets && exportPassphrase.length < 8) {
      setExportError(tt('backup.passphraseMin'))
      return
    }
    setExporting(true)
    try {
      const { blob, filename } = await api.exportBackup({
        format,
        includeHosts,
        includeKeys,
        includeKnownHosts,
        includeSecrets: format === 'backup' ? includeSecrets : false,
        bundlePathKeys: format === 'backup' && includeSecrets ? bundlePathKeys : false,
        passphrase: format === 'backup' && includeSecrets ? exportPassphrase : undefined,
      })
      triggerDownload(blob, filename)
      setExportMsg(tt('backup.exported', { filename }))
      setExportPassphrase('')
    } catch (cause) {
      setExportError(errorMessage(cause))
    } finally {
      setExporting(false)
    }
  }

  const runPreview = async (parsed: unknown, pass?: string): Promise<void> => {
    setImportError(null)
    setImportResult(null)
    setImporting(true)
    try {
      const res = await api.previewBackup(parsed, pass || undefined)
      setPreview(res)
    } catch (cause) {
      setPreview(null)
      setImportError(errorMessage(cause))
    } finally {
      setImporting(false)
    }
  }

  const handleFileChange = async (file: File | undefined): Promise<void> => {
    if (!file) return
    setImportFilename(file.name)
    setPreview(null)
    setImportResult(null)
    setImportError(null)
    try {
      const text = await file.text()
      const parsed = JSON.parse(text) as unknown
      setImportRaw(parsed)
      await runPreview(parsed, importPassphrase)
    } catch (cause) {
      setImportRaw(null)
      setImportError(errorMessage(cause))
    }
  }

  const handleImport = async (): Promise<void> => {
    if (!importRaw) return
    setImportError(null)
    setImporting(true)
    try {
      const res = await api.importBackup(importRaw, {
        passphrase: importPassphrase || undefined,
        strategy,
        overwriteKnownHosts,
      })
      setImportResult(res)
      setPreview(null)
      setImportPassphrase('')
      setImportRaw(null)
      setImportFilename('')
      if (fileRef.current) fileRef.current.value = ''
    } catch (cause) {
      setImportError(errorMessage(cause))
    } finally {
      setImporting(false)
    }
  }

  const mismatchCount = preview?.knownHosts.filter(k => k.mismatch).length ?? 0

  return (
    <div className={css.tabBody}>
      <div className={css.formCard}>
        <h3 className={css.modalTitle}>{tt('backup.exportTitle')}</h3>
        <p className={css.cellMuted} style={{ margin: 0, fontSize: 12.5 }}>{tt('backup.exportHint')}</p>
        <div className={css.formRow} style={{ flexWrap: 'wrap', gap: 12 }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
            <input type="checkbox" checked={includeHosts} onChange={e => { setIncludeHosts(e.target.checked) }} />
            {tt('backup.includeHosts')}
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
            <input type="checkbox" checked={includeKeys} onChange={e => { setIncludeKeys(e.target.checked) }} />
            {tt('backup.includeKeys')}
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
            <input type="checkbox" checked={includeKnownHosts} onChange={e => { setIncludeKnownHosts(e.target.checked) }} />
            {tt('backup.includeKnownHosts')}
          </label>
        </div>
        <div className={css.formRow} style={{ flexWrap: 'wrap', gap: 12 }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 500 }}>
            <input type="checkbox" checked={includeSecrets} onChange={e => { setIncludeSecrets(e.target.checked) }} />
            {tt('backup.includeSecrets')}
          </label>
          {includeSecrets && (
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
              <input type="checkbox" checked={bundlePathKeys} onChange={e => { setBundlePathKeys(e.target.checked) }} />
              {tt('backup.bundlePathKeys')}
            </label>
          )}
        </div>
        {includeSecrets && (
          <label className={css.field} style={{ maxWidth: 360 }}>
            <span className={css.fieldLabel}>{tt('backup.passphrase')}</span>
            <input
              type="password"
              className={css.input}
              placeholder={tt('backup.passphrasePlaceholder')}
              value={exportPassphrase}
              onChange={e => { setExportPassphrase(e.target.value) }}
              autoComplete="new-password"
            />
          </label>
        )}
        {exportError !== null && <div className={css.formError}>{exportError}</div>}
        {exportMsg !== null && <div className={css.banner} data-tone="ok">{exportMsg}</div>}
        <div className={css.toolbar}>
          <button
            type="button"
            className={css.primaryButton}
            disabled={exporting || (!includeHosts && !includeKeys && !includeKnownHosts)}
            onClick={() => { void handleExport('backup') }}
          >
            {includeSecrets ? tt('backup.exportEncryptedBtn') : tt('backup.exportMetaBtn')}
          </button>
          <button
            type="button"
            className={css.ghostButton}
            disabled={exporting}
            onClick={() => { void handleExport('ssh-config') }}
          >
            {tt('backup.exportSshConfig')}
          </button>
        </div>
      </div>

      <div className={css.formCard}>
        <h3 className={css.modalTitle}>{tt('backup.importTitle')}</h3>
        <p className={css.cellMuted} style={{ margin: 0, fontSize: 12.5 }}>{tt('backup.importHint')}</p>
        <div className={css.toolbar}>
          <input
            ref={fileRef}
            type="file"
            accept=".json,.dshssh.json"
            onChange={e => { void handleFileChange(e.target.files?.[0]) }}
          />
          {importFilename !== '' && <span className={css.mono} style={{ fontSize: 12 }}>{importFilename}</span>}
        </div>
        {preview !== null && preview.needsPassphrase && (
          <div className={css.toolbar}>
            <input
              type="password"
              className={css.input}
              style={{ maxWidth: 280 }}
              placeholder={tt('backup.importPassphrasePlaceholder')}
              value={importPassphrase}
              onChange={e => { setImportPassphrase(e.target.value) }}
              autoComplete="current-password"
            />
            <button
              type="button"
              className={css.primaryButton}
              disabled={importing || importPassphrase === '' || importRaw === null}
              onClick={() => { void runPreview(importRaw, importPassphrase) }}
            >
              {tt('backup.decryptPreview')}
            </button>
          </div>
        )}
        {importError !== null && <div className={css.formError}>{importError}</div>}
        {preview !== null && !preview.needsPassphrase && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className={css.banner}>
              {tt('backup.previewSummary', {
                hosts: preview.hosts.length,
                hostConflicts: preview.hosts.filter(h => h.conflict).length,
                keys: preview.keys.length,
                keyConflicts: preview.keys.filter(k => k.conflict).length,
                known: preview.knownHosts.length,
                knownConflicts: preview.knownHosts.filter(k => k.conflict).length,
              })}
            </div>
            {preview.warnings.length > 0 && (
              <div className={css.banner} data-tone="warn" style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {preview.warnings.map((w, i) => <div key={i}>{w}</div>)}
              </div>
            )}
            <div className={css.toolbar}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
                <span>{tt('backup.strategyLabel')}</span>
                <select
                  className={css.groupBySelect}
                  value={strategy}
                  onChange={e => { setStrategy(e.target.value as BackupConflictStrategy) }}
                >
                  <option value="skip">{tt('backup.strategy.skip')}</option>
                  <option value="overwrite">{tt('backup.strategy.overwrite')}</option>
                  <option value="rename">{tt('backup.strategy.rename')}</option>
                </select>
              </label>
              {mismatchCount > 0 && (
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: 'var(--dsw-alias-state-error-primary)' }}>
                  <input type="checkbox" checked={overwriteKnownHosts} onChange={e => { setOverwriteKnownHosts(e.target.checked) }} />
                  {tt('backup.allowMismatchOverwrite', { count: mismatchCount })}
                </label>
              )}
              <button
                type="button"
                className={css.primaryButton}
                disabled={importing}
                onClick={() => { void handleImport() }}
              >
                {tt('backup.confirmImport')}
              </button>
            </div>
          </div>
        )}
        {importResult !== null && (
          <div className={css.banner} data-tone="ok">
            {tt('backup.importDone', {
              hAdd: importResult.hosts.added,
              hOver: importResult.hosts.overwritten,
              hRen: importResult.hosts.renamed,
              hSkip: importResult.hosts.skipped,
              kAdd: importResult.keys.added,
              kOver: importResult.keys.overwritten,
              kSkip: importResult.keys.skipped,
              khAdd: importResult.knownHosts.added,
              khBlock: importResult.knownHosts.mismatchBlocked,
            })}
          </div>
        )}
      </div>
    </div>
  )
}
