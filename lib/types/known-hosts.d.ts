/**
 * SSH host key verification against `~/.ssh/known_hosts` and `$DSH_HOME/dsh-ssh-known-hosts.json`.
 * Computes OpenSSH SHA256 fingerprints, enforces `tofu` / `strict` / `off` policies,
 * records pending/trusted entries for UI management, and ALWAYS rejects changed/revoked keys.
 */
import type { HostKeyPolicy, KnownHostEntry, KnownHostSource } from './protocol.ts';
export declare function knownHostsStorePath(): string;
export declare function sshKnownHostsPath(): string;
/** Canonical host key identifier matching OpenSSH (`host` for port 22, `[host]:port` otherwise). */
export declare function formatHostKey(host: string, port?: number): string;
/** Compute OpenSSH-compatible SHA256 fingerprint (`SHA256:<base64 without trailing '='>`). */
export declare function computeHostKeyFingerprint(key: Buffer): string;
/** Parse the SSH wire-format key algorithm name (e.g. `ssh-ed25519`, `ssh-rsa`). */
export declare function parseHostKeyType(key: Buffer): string;
export interface KnownHostVerifyResult {
    ok: boolean;
    reason: 'trusted' | 'tofu-trusted' | 'policy-off' | 'unknown' | 'mismatch' | 'revoked';
    hostKey: string;
    keyType: string;
    fingerprint: string;
    expectedFingerprint?: string;
    error?: string;
}
export declare class KnownHostsStore {
    readonly path: string;
    private readonly sshKnownHostsOverride;
    constructor(path?: string, sshKnownHostsOverride?: string);
    list(): KnownHostEntry[];
    find(hostKey: string): KnownHostEntry | undefined;
    /** Add or update a trusted host key entry. */
    trust(input: {
        host: string;
        port?: number;
        keyType?: string;
        fingerprint: string;
        source?: KnownHostSource;
    }): KnownHostEntry;
    /** Approve a pending host key entry (optionally verifying its fingerprint). */
    approve(hostKey: string, expectedFingerprint?: string): KnownHostEntry;
    /** Remove a known host entry by hostKey. */
    remove(hostKey: string): boolean;
    /**
     * Verify a server's raw SSH public key against `~/.ssh/known_hosts` and
     * `$DSH_HOME/dsh-ssh-known-hosts.json`.
     *
     * - ALWAYS rejects `@revoked` keys and changed/mismatched keys.
     * - `tofu`: trusts and persists unknown keys on first use.
     * - `strict`: records unknown keys as `pending` for UI approval and rejects the connection.
     * - `off`: allows unknown keys (still rejects mismatched/revoked keys).
     */
    verify(host: string, port: number, key: Buffer, policy?: HostKeyPolicy): KnownHostVerifyResult;
    private load;
    private save;
}
//# sourceMappingURL=known-hosts.d.ts.map