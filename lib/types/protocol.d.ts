/** Pure wire types shared by the Host routes and browser client. */
export type SshAuthKind = 'key' | 'password' | 'agent';
export type HostKeyPolicy = 'tofu' | 'strict' | 'off';
export type KnownHostStatus = 'trusted' | 'pending';
export type KnownHostSource = 'tofu' | 'manual' | 'ssh_known_hosts';
/** Persisted known-host entry in `$DSH_HOME/dsh-ssh-known-hosts.json`. */
export interface KnownHostEntry {
    /** Canonical host key identifier: `host` (port 22) or `[host]:port`. */
    hostKey: string;
    host: string;
    port: number;
    keyType: string;
    /** OpenSSH SHA256 fingerprint (`SHA256:...`). */
    fingerprint: string;
    status: KnownHostStatus;
    source: KnownHostSource;
    addedAt: number;
    updatedAt: number;
}
/** Persisted host entry in `$DSH_HOME/dsh-ssh.json`. */
export interface SshHostEntry {
    /** Stable user-chosen identifier used by every operation. */
    alias: string;
    host: string;
    port: number;
    user: string;
    auth: {
        kind: SshAuthKind;
        keyPath?: string;
        passphrase?: string;
        password?: string;
        /** Imported private-key body; runtime-only and never persisted in plaintext. */
        privateKey?: string;
        /** Managed record selected by the user; retained for panel matching after its material is copied. */
        managedKeyId?: string;
        /** Agent socket path, `pageant`, or undefined for SSH_AUTH_SOCK then the Windows OpenSSH pipe. */
        agentPath?: string;
    };
    /** Local aliases connected through in order. */
    proxyJump: string[];
    /**
     * Shell command whose stdio transports the connection. Expand `%h`, `%p`,
     * `%r`, `%n`, and `%%`; empty or `none` disables it. Mutually exclusive with
     * a non-empty proxyJump.
     */
    proxyCommand?: string;
    description?: string;
    environment?: string;
    tags: string[];
    location?: string;
    /** Opt in to remote signing through this machine's agent; stored only when enabled. */
    forwardAgent?: boolean;
    createdAt: number;
    updatedAt: number;
}
/** Secret-free host projection safe for the browser and agent. */
export interface SshHostSummary {
    alias: string;
    host: string;
    port: number;
    user: string;
    auth: SshAuthKind;
    keyReady: boolean;
    proxyJump: string[];
    /** Configured ProxyCommand echoed only to the browser form. */
    proxyCommand?: string;
    description?: string;
    environment?: string;
    tags: string[];
    location?: string;
    /** Always a definite boolean so entries stored before forwarding still satisfy browser and tool contracts. */
    forwardAgent: boolean;
    createdAt: number;
    updatedAt: number;
}
/** Browser-only projection carrying the key path needed for managed-key matching. */
export interface SshPanelHostSummary extends SshHostSummary {
    /** Private-key path; never exposed through agent or service summaries. */
    keyPath?: string;
    /** Managed key selected for this host; never exposed through agent or service summaries. */
    managedKeyId?: string;
}
export interface SshKeyEntry {
    id: string;
    name: string;
    source: 'path' | 'inline';
    /** Absolute local path for path-backed keys. */
    path?: string;
    /** Imported private-key body; runtime-only and never persisted in plaintext. */
    privateKey?: string;
    passphrase?: string;
    note?: string;
    createdAt: number;
    updatedAt: number;
}
/** Secret-free managed-key projection for the browser. */
export interface SshKeySummary {
    id: string;
    name: string;
    source: 'path' | 'inline';
    path?: string;
    hasPrivateKey: boolean;
    hasPassphrase: boolean;
    note?: string;
    /** Whether the local path exists, checked with stat only. */
    exists: boolean;
    usedBy: string[];
    createdAt: number;
    updatedAt: number;
}
/** Null passphrase explicitly clears it on update. */
export interface SshKeyPayload {
    name?: string;
    source?: 'path' | 'inline';
    path?: string;
    /** Omission preserves an imported key while editing; null clears it. */
    privateKey?: string | null;
    passphrase?: string | null;
    /** Empty string clears the note; omission preserves it. */
    note?: string;
}
export interface ExecResult {
    success: boolean;
    /** Remote exit code, or null when the channel died without one. */
    exitCode: number | null;
    timedOut: boolean;
    stdout: string;
    stderr: string;
    durationMs: number;
    /** Connection error when the command never ran. */
    error?: string;
    /** True when the engine capture cap dropped trailing stdout or stderr bytes. */
    truncated?: boolean;
}
export interface ClusterResult {
    alias: string;
    ok: boolean;
    exitCode?: number | null;
    timedOut?: boolean;
    stdout?: string;
    stderr?: string;
    durationMs?: number;
    error?: string;
    truncated?: boolean;
}
export interface TransferProgress {
    phase: 'connecting' | 'transferring' | 'done' | 'error';
    file: string;
    transferred: number;
    total: number;
    percent: number;
    speedBps?: number;
    error?: string;
}
export interface TunnelInfo {
    id: string;
    alias: string;
    localPort: number;
    remoteHost: string;
    remotePort: number;
    state: 'forwarding' | 'connecting' | 'failed';
    error?: string;
    startedAt: number;
}
export interface RemoteDirEntry {
    name: string;
    type: 'dir' | 'file' | 'other';
    size: number;
    mtimeMs: number;
    mode?: number;
}
export interface TestResult {
    ok: boolean;
    latencyMs?: number;
    error?: string;
}
/** Host create/update payload; updates take the alias from the URL. */
export interface HostPayload {
    alias?: string;
    host: string;
    port?: number;
    user: string;
    /** Required on create; omission on update preserves secrets the browser never receives. */
    auth?: SshHostEntry['auth'];
    /** Transient managed-key selection resolved on the Host and never persisted on the host row. */
    managedKeyId?: string;
    proxyJump?: string[];
    /** Empty string or `none` clears the stored command; omission preserves it. */
    proxyCommand?: string;
    description?: string;
    environment?: string;
    tags?: string[];
    location?: string;
    /** Omission preserves forwarding; false clears it. */
    forwardAgent?: boolean;
}
export type ImportSkipReason = 'wildcard' | 'existing' | 'match' | 'invalid';
export interface ImportSkipBlock {
    /** Skipped Host pattern or `Match` label. */
    name: string;
    reason: ImportSkipReason;
}
export interface ImportResult {
    parsed: number;
    added: number;
    skipped: number;
    /** Skipped blocks in scan order, deduplicated by name. */
    skippedBlocks: ImportSkipBlock[];
}
export type TerminalServerFrame = 
/** The shell is ready; sessionId reattaches after a view detach. */
{
    type: 'ready';
    alias: string;
    sessionId: string;
} | {
    type: 'output';
    data: string;
} | {
    type: 'exit';
    code: number | null;
    error?: string;
} | {
    type: 'auth_prompt';
    name: string;
    instructions: string;
    prompts: Array<{
        prompt: string;
        echo: boolean;
    }>;
};
export type TerminalClientFrame = {
    type: 'input';
    data: string;
} | {
    type: 'resize';
    cols: number;
    rows: number;
} | {
    type: 'auth_response';
    responses: string[];
}
/** Leave the socket while the host keeps the shell alive for a reattach. */
 | {
    type: 'detach';
}
/** End the session outright (the view's disconnect control). */
 | {
    type: 'close';
};
export declare const SSH_API_BASE: "/api/dsh-ssh";
export declare const SSH_API: {
    readonly hosts: string;
    readonly keys: string;
    readonly keyGenerateDeploy: string;
    readonly knownHosts: string;
    readonly backupExport: string;
    readonly backupPreview: string;
    readonly backupImport: string;
    readonly importSshConfig: string;
    readonly test: string;
    readonly exec: string;
    readonly cluster: string;
    readonly upload: string;
    readonly download: string;
    readonly ls: string;
    readonly tunnel: string;
    readonly terminal: string;
};
export interface BackupExportOptions {
    includeHosts?: boolean;
    includeKeys?: boolean;
    includeSecrets?: boolean;
    bundlePathKeys?: boolean;
    includeKnownHosts?: boolean;
    passphrase?: string;
    format?: 'backup' | 'ssh-config';
}
export type BackupConflictStrategy = 'skip' | 'overwrite' | 'rename';
export interface BackupEncryptedBlob {
    kdf: 'scrypt';
    salt: string;
    iv: string;
    tag: string;
    ciphertext: string;
    n: number;
    r: number;
    p: number;
}
export interface BackupFileV1 {
    format: 'dsh-ssh-backup';
    version: 1;
    exportedAt: string;
    encrypted: boolean;
    included: {
        hosts: boolean;
        keys: boolean;
        secrets: boolean;
        knownHosts: boolean;
    };
    hosts?: SshHostEntry[];
    keys?: SshKeyEntry[];
    knownHosts?: KnownHostEntry[];
    secrets?: BackupEncryptedBlob;
}
export interface BackupPreviewItem {
    id: string;
    label: string;
    conflict: boolean;
    detail?: string;
}
export interface BackupPreviewResult {
    encrypted: boolean;
    needsPassphrase: boolean;
    included: BackupFileV1['included'];
    exportedAt: string;
    hosts: BackupPreviewItem[];
    keys: BackupPreviewItem[];
    knownHosts: Array<BackupPreviewItem & {
        mismatch?: boolean;
    }>;
    warnings: string[];
}
export interface BackupImportResult {
    ok: true;
    backupPath?: string;
    hosts: {
        added: number;
        overwritten: number;
        renamed: number;
        skipped: number;
    };
    keys: {
        added: number;
        overwritten: number;
        renamed: number;
        skipped: number;
    };
    knownHosts: {
        added: number;
        overwritten: number;
        skipped: number;
        mismatchBlocked: number;
    };
    affectedAliases: string[];
}
export interface KeyGenerateDeployPayload {
    alias: string;
    name?: string;
    comment?: string;
    passphrase?: string;
    switchHostAuth?: boolean;
}
export interface KeyGenerateDeployResult {
    ok: true;
    key: SshKeySummary;
    alias: string;
    publicKey: string;
    fingerprint: string;
    /** Returned ONCE in this response only; never persisted in plaintext or re-served. */
    privateKey: string;
    filename: string;
    switchedHostAuth: boolean;
    alreadyAuthorized: boolean;
}
export type TransferStreamLine = {
    type: 'progress';
    progress: TransferProgress;
} | {
    type: 'result';
    ok: boolean;
    transferredBytes?: number;
    error?: string;
};
//# sourceMappingURL=protocol.d.ts.map