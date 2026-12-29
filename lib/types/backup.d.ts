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
import type { KnownHostsStore } from './known-hosts.ts';
import type { BackupConflictStrategy, BackupExportOptions, BackupFileV1, BackupImportResult, BackupPreviewResult, SshHostEntry } from './protocol.ts';
import { type HostStore } from './store.ts';
/** Render a secret-free OpenSSH `~/.ssh/config` text representation of configured hosts. */
export declare function renderSshConfig(hosts: readonly SshHostEntry[]): string;
/** Build a portable backup JSON object from the local stores. */
export declare function buildBackup(store: HostStore, knownHosts: KnownHostsStore, options: BackupExportOptions): BackupFileV1;
/** Read-only preview: validates structure, optionally decrypts secrets, and reports conflicts. */
export declare function previewBackup(store: HostStore, knownHosts: KnownHostsStore, raw: unknown, passphrase?: string): BackupPreviewResult;
/** Import backup into local stores with conflict strategy, auto `.bak` backup, and local re-encryption. */
export declare function importBackup(store: HostStore, knownHosts: KnownHostsStore, raw: unknown, options: {
    passphrase?: string;
    strategy?: BackupConflictStrategy;
    overwriteKnownHosts?: boolean;
}): BackupImportResult;
//# sourceMappingURL=backup.d.ts.map