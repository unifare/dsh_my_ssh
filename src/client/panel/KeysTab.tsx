/** Register local key paths or import private-key bodies without ever echoing stored key material, and manage trusted SSH host keys. */
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import type { SshApi } from '../api.ts'
import type { KnownHostEntry, SshKeyPayload, SshKeySummary } from '../../protocol.ts'
import { HelpHint } from '../HelpHint.tsx'
import { errorMessage, ModalFormFooter, tt } from './helpers.ts'
import css from './panel.module.css'

interface KeysTabProps {
  api: SshApi
  confirmAction?: (message: string) => boolean
}

type KeyDialog = { mode: 'create' } | { mode: 'edit'; key: SshKeySummary }

function KeyFormDialog(props: {
  api: SshApi
  editing?: SshKeySummary
  onClose: () => void
  onSaved: () => void
  confirmAction: (message: string) => boolean
}) {
  const { api, editing, onClose, onSaved, confirmAction } = props
  const [name, setName] = useState(editing?.name ?? '')
  const [source, setSource] = useState<'path' | 'inline'>(editing?.source ?? 'path')
  const [path, setPath] = useState(editing?.path ?? '')
  const [privateKey, setPrivateKey] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [clearPassphrase, setClearPassphrase] = useState(false)
  const [note, setNote] = useState(editing?.note ?? '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const keyPathId = useId()
  const privateKeyId = useId()
  const passphraseId = useId()

  useEffect(() => {
    const onKey = (event: KeyboardEvent): void => { if (event.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey) }
  }, [onClose])

  const save = async (): Promise<void> => {
    if (name.trim() === '' || (source === 'path' && path.trim() === '')) {
      setError(tt('keys.required'))
      return
    }
    if (source === 'inline' && editing === undefined && privateKey.trim() === '') {
      setError(tt('keys.privateKeyRequired'))
      return
    }
    if (editing !== undefined && editing.usedBy.length > 0) {
      const confirmed = confirmAction(tt('keys.editConfirm', {
        count: editing.usedBy.length,
        hosts: editing.usedBy.join(', '),
      }))
      if (!confirmed) return
    }
    const payload: SshKeyPayload = {
      name: name.trim(),
      source,
      ...(source === 'path' ? { path: path.trim() } : {}),
      ...(source === 'inline' && privateKey !== '' ? { privateKey } : {}),
      note,
      ...(passphrase !== '' ? { passphrase }
        : editing !== undefined && clearPassphrase ? { passphrase: null }
          : {}),
    }
    setSaving(true)
    setError(null)
    try {
      if (editing === undefined) await api.createKey(payload)
      else await api.updateKey(editing.id, payload)
      onSaved()
    } catch (cause) {
      setError(errorMessage(cause))
      setSaving(false)
    }
  }

  return (
    <div className={css.modalBackdrop} onClick={onClose}>
      <div className={css.modal} role="dialog" aria-modal="true" aria-label={editing === undefined ? tt('keys.form.create') : tt('keys.form.edit', { name: editing.name })} onClick={event => { event.stopPropagation() }}>
        <h3 className={css.modalTitle}>{editing === undefined ? tt('keys.form.create') : tt('keys.form.edit', { name: editing.name })}</h3>
        <label className={css.field}>
          <span className={css.fieldLabel}>{tt('keys.name')}</span>
          <input className={css.input} value={name} onChange={event => { setName(event.target.value) }} />
        </label>
        <div className={css.field}>
          <span className={css.fieldLabel}>{tt('keys.source')}</span>
          <div className={css.radioRow}>
            <label className={css.radioLabel}>
              <input type="radio" name="dsh-ssh-key-source" checked={source === 'path'} onChange={() => { setSource('path') }} />
              {tt('keys.source.path')}
            </label>
            <label className={css.radioLabel}>
              <input type="radio" name="dsh-ssh-key-source" checked={source === 'inline'} onChange={() => { setSource('inline') }} />
              {tt('keys.source.inline')}
            </label>
          </div>
        </div>
        {source === 'path' ? (
          <div className={css.field}>
            <div className={css.labelWithHelp}>
              <label className={css.fieldLabel} htmlFor={keyPathId}>{tt('form.keyPath')}</label>
              <HelpHint label={`? ${tt('form.keyPath')}`} content={tt('keys.pathHint')} />
            </div>
            <input id={keyPathId} className={css.input} value={path} onChange={event => { setPath(event.target.value) }} />
          </div>
        ) : (
          <div className={css.field}>
            <div className={css.labelWithHelp}>
              <label className={css.fieldLabel} htmlFor={privateKeyId}>{tt('keys.privateKey')}</label>
              <HelpHint
                label={`? ${tt('keys.privateKey')}`}
                content={editing?.hasPrivateKey === true ? tt('keys.privateKeyStoredHint') : tt('keys.privateKeyHint')}
              />
            </div>
            <textarea id={privateKeyId} className={`${css.input} ${css.textarea}`} value={privateKey} spellCheck={false} onChange={event => { setPrivateKey(event.target.value) }} />
            <input
              type="file"
              accept=".pem,.key,.txt,text/plain"
              onChange={event => {
                const file = event.target.files?.[0]
                if (file === undefined) return
                void file.text().then(setPrivateKey, cause => { setError(errorMessage(cause)) })
              }}
            />
          </div>
        )}
        <div className={css.field}>
          <div className={css.labelWithHelp}>
            <label className={css.fieldLabel} htmlFor={passphraseId}>{tt('form.passphrase')}</label>
            <HelpHint label={`? ${tt('form.passphrase')}`} content={tt('keys.passphraseHint')} />
          </div>
          <input id={passphraseId} className={css.input} type="password" value={passphrase} disabled={clearPassphrase} onChange={event => { setPassphrase(event.target.value) }} />
        </div>
        {editing?.hasPassphrase === true && (
          <label className={css.radioLabel}>
            <input type="checkbox" checked={clearPassphrase} onChange={event => {
              const checked = event.target.checked
              setClearPassphrase(checked)
              if (checked) setPassphrase('')
            }} />
            {tt('keys.clearPassphrase')}
          </label>
        )}
        <label className={css.field}>
          <span className={css.fieldLabel}>{tt('form.description')}</span>
          <input className={css.input} value={note} onChange={event => { setNote(event.target.value) }} />
        </label>
        {error !== null && <p className={css.formError}>{tt('common.error', { error })}</p>}
        <ModalFormFooter saving={saving} onClose={onClose} onSave={save} />
      </div>
    </div>
  )
}

function TrustHostKeyDialog(props: {
  api: SshApi
  onClose: () => void
  onSaved: () => void
}) {
  const { api, onClose, onSaved } = props
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [keyType, setKeyType] = useState('ssh-ed25519')
  const [fingerprint, setFingerprint] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fpId = useId()

  useEffect(() => {
    const onKey = (event: KeyboardEvent): void => { if (event.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey) }
  }, [onClose])

  const save = async (): Promise<void> => {
    if (host.trim() === '' || fingerprint.trim() === '') {
      setError(tt('knownHosts.form.required'))
      return
    }
    const portNum = Number(port)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setError(tt('form.portInvalid'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      await api.trustKnownHost({
        host: host.trim(),
        port: portNum,
        keyType: keyType.trim() === '' ? undefined : keyType.trim(),
        fingerprint: fingerprint.trim(),
      })
      onSaved()
    } catch (cause) {
      setError(errorMessage(cause))
      setSaving(false)
    }
  }

  return (
    <div className={css.modalBackdrop} onClick={onClose}>
      <div className={css.modal} role="dialog" aria-modal="true" aria-label={tt('knownHosts.form.title')} onClick={event => { event.stopPropagation() }}>
        <h3 className={css.modalTitle}>{tt('knownHosts.form.title')}</h3>
        <div className={css.formRow}>
          <label className={css.field}>
            <span className={css.fieldLabel}>{tt('knownHosts.form.host')}</span>
            <input className={css.input} value={host} onChange={event => { setHost(event.target.value) }} />
          </label>
          <label className={css.field}>
            <span className={css.fieldLabel}>{tt('knownHosts.form.port')}</span>
            <input className={css.input} type="number" min={1} max={65535} value={port} onChange={event => { setPort(event.target.value) }} />
          </label>
        </div>
        <label className={css.field}>
          <span className={css.fieldLabel}>{tt('knownHosts.form.keyType')}</span>
          <input className={css.input} value={keyType} onChange={event => { setKeyType(event.target.value) }} />
        </label>
        <div className={css.field}>
          <div className={css.labelWithHelp}>
            <label className={css.fieldLabel} htmlFor={fpId}>{tt('knownHosts.form.fingerprint')}</label>
            <HelpHint label={`? ${tt('knownHosts.form.fingerprint')}`} content={tt('knownHosts.form.fingerprintHint')} maxWidth={360} />
          </div>
          <input id={fpId} className={css.input} placeholder="SHA256:..." value={fingerprint} onChange={event => { setFingerprint(event.target.value) }} />
        </div>
        {error !== null && <p className={css.formError}>{tt('common.error', { error })}</p>}
        <ModalFormFooter saving={saving} onClose={onClose} onSave={save} />
      </div>
    </div>
  )
}

function sourceLabel(source: KnownHostEntry['source']): string {
  if (source === 'tofu') return tt('knownHosts.source.tofu')
  if (source === 'manual') return tt('knownHosts.source.manual')
  return tt('knownHosts.source.ssh_known_hosts')
}

export function KeysTab({ api, confirmAction }: KeysTabProps) {
  const ask = confirmAction ?? ((message: string): boolean => window.confirm(message))
  const [keys, setKeys] = useState<SshKeySummary[] | null>(null)
  const [knownHosts, setKnownHosts] = useState<KnownHostEntry[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [dialog, setDialog] = useState<KeyDialog | null>(null)
  const [trustDialogOpen, setTrustDialogOpen] = useState(false)
  const mounted = useRef(true)
  useEffect(() => () => { mounted.current = false }, [])

  const load = useCallback(async (): Promise<void> => {
    try {
      const [keyList, knownList] = await Promise.all([
        api.listKeys(),
        api.listKnownHosts().catch(() => [] as KnownHostEntry[]),
      ])
      if (!mounted.current) return
      setKeys(keyList)
      setKnownHosts(knownList)
      setError(null)
    } catch (cause) {
      if (mounted.current) setError(errorMessage(cause))
    }
  }, [api])
  useEffect(() => { void load() }, [load])

  const remove = async (key: SshKeySummary): Promise<void> => {
    const message = key.usedBy.length === 0
      ? tt('keys.deleteConfirmUnused', { name: key.name })
      : tt('keys.deleteConfirm', { name: key.name, count: key.usedBy.length, hosts: key.usedBy.join(', ') })
    if (!ask(message)) return
    try {
      await api.deleteKey(key.id)
      await load()
    } catch (cause) {
      if (mounted.current) setError(errorMessage(cause))
    }
  }

  const approveKnownHost = async (entry: KnownHostEntry): Promise<void> => {
    try {
      await api.approveKnownHost(entry.hostKey, entry.fingerprint)
      if (!mounted.current) return
      setNotice(tt('knownHosts.approved', { hostKey: entry.hostKey }))
      await load()
    } catch (cause) {
      if (mounted.current) setError(errorMessage(cause))
    }
  }

  const removeKnownHost = async (entry: KnownHostEntry): Promise<void> => {
    if (!ask(tt('knownHosts.removeConfirm', { hostKey: entry.hostKey }))) return
    try {
      await api.removeKnownHost(entry.hostKey)
      await load()
    } catch (cause) {
      if (mounted.current) setError(errorMessage(cause))
    }
  }

  return (
    <div className={css.tabBody}>
      <div className={css.toolbar}>
        <div className={css.toolbarSpacer} />
        <button type="button" className={css.primaryButton} onClick={() => { setDialog({ mode: 'create' }) }}>{tt('keys.add')}</button>
      </div>
      {notice !== null && <div className={css.banner} data-kind="ok">{notice}</div>}
      {error !== null && <div className={css.banner} data-kind="error">{tt('common.error', { error })}</div>}
      {keys === null && error === null && <div className={css.loading}>{tt('common.loading')}</div>}
      {keys !== null && keys.length === 0 && <div className={css.empty}>{tt('keys.empty')}</div>}
      {keys !== null && keys.length > 0 && (
        <div className={css.tableWrap}>
          <table className={css.table}>
            <thead><tr>
              <th>{tt('keys.col.name')}</th>
              <th>{tt('keys.col.source')}</th>
              <th>{tt('keys.col.status')}</th>
              <th>{tt('keys.col.usedBy')}</th>
              <th>{tt('hosts.col.description')}</th>
              <th>{tt('hosts.col.actions')}</th>
            </tr></thead>
            <tbody>{keys.map(key => (
              <tr key={key.id}>
                <td>{key.name}</td>
                <td className={css.mono}>{key.source === 'path' ? key.path : tt('keys.imported')}</td>
                <td><span className={css.badge} data-status={key.exists ? 'ok' : 'fail'}>{key.source === 'inline' ? tt('keys.imported') : key.exists ? tt('keys.exists') : tt('keys.missing')}</span></td>
                <td>{key.usedBy.length === 0 ? tt('keys.unused') : tt('keys.usedBy', { count: key.usedBy.length, hosts: key.usedBy.join(', ') })}</td>
                <td className={css.cellMuted}>{key.note ?? ''}</td>
                <td><div className={css.actions}>
                  <button type="button" className={css.linkButton} onClick={() => { setDialog({ mode: 'edit', key }) }}>{tt('hosts.edit')}</button>
                  <button type="button" className={css.linkButton} data-danger onClick={() => { void remove(key) }}>{tt('hosts.delete')}</button>
                </div></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}

      <div className={css.toolbar} style={{ marginTop: 12 }}>
        <div className={css.labelWithHelp}>
          <strong style={{ fontSize: 13 }}>{tt('knownHosts.title')}</strong>
          <HelpHint label={`? ${tt('knownHosts.title')}`} content={tt('knownHosts.hint')} maxWidth={340} />
        </div>
        <div className={css.toolbarSpacer} />
        <button type="button" className={css.ghostButton} onClick={() => { void load() }}>{tt('common.refresh')}</button>
        <button type="button" className={css.ghostButton} onClick={() => { setTrustDialogOpen(true) }}>{tt('knownHosts.add')}</button>
      </div>
      {knownHosts !== null && knownHosts.length === 0 && <div className={css.empty}>{tt('knownHosts.empty')}</div>}
      {knownHosts !== null && knownHosts.length > 0 && (
        <div className={css.tableWrap}>
          <table className={css.table}>
            <thead><tr>
              <th>{tt('knownHosts.col.hostKey')}</th>
              <th>{tt('knownHosts.col.keyType')}</th>
              <th>{tt('knownHosts.col.fingerprint')}</th>
              <th>{tt('knownHosts.col.status')}</th>
              <th>{tt('knownHosts.col.source')}</th>
              <th>{tt('hosts.col.actions')}</th>
            </tr></thead>
            <tbody>{knownHosts.map(entry => (
              <tr key={entry.hostKey}>
                <td className={css.mono}>{entry.hostKey}</td>
                <td className={css.mono}>{entry.keyType}</td>
                <td className={css.mono}>{entry.fingerprint}</td>
                <td>
                  <span className={css.badge} data-status={entry.status === 'trusted' ? 'ok' : 'timeout'}>
                    {entry.status === 'trusted' ? tt('knownHosts.status.trusted') : tt('knownHosts.status.pending')}
                  </span>
                </td>
                <td className={css.cellMuted}>{sourceLabel(entry.source)}</td>
                <td><div className={css.actions}>
                  {entry.status === 'pending' && (
                    <button type="button" className={css.linkButton} onClick={() => { void approveKnownHost(entry) }}>
                      {tt('knownHosts.approve')}
                    </button>
                  )}
                  <button type="button" className={css.linkButton} data-danger onClick={() => { void removeKnownHost(entry) }}>
                    {tt('knownHosts.remove')}
                  </button>
                </div></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}

      {dialog !== null && (
        <KeyFormDialog
          api={api}
          editing={dialog.mode === 'edit' ? dialog.key : undefined}
          onClose={() => { setDialog(null) }}
          onSaved={() => { setDialog(null); void load() }}
          confirmAction={ask}
        />
      )}
      {trustDialogOpen && (
        <TrustHostKeyDialog
          api={api}
          onClose={() => { setTrustDialogOpen(false) }}
          onSaved={() => { setTrustDialogOpen(false); void load() }}
        />
      )}
    </div>
  )
}
