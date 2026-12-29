/**
 * Pure Node.js OpenSSH Ed25519 keypair generator and safe authorized_keys deploy command builder.
 * Zero external dependencies.
 */
export interface GeneratedOpenSshKeyPair {
    publicKey: string;
    privateKey: string;
    fingerprint: string;
}
/**
 * Generate an Ed25519 keypair encoded in standard OpenSSH format.
 * Compatible directly with `ssh2`, OpenSSH `sshd`, and `~/.ssh/authorized_keys`.
 */
export declare function generateOpenSshEd25519KeyPair(comment?: string): GeneratedOpenSshKeyPair;
/**
 * Build an idempotent POSIX shell command that appends `publicKey` to `~/.ssh/authorized_keys`
 * with strict `0700`/`0600` permissions. Prints `ALREADY_PRESENT` or `DEPLOYED`.
 */
export declare function buildAuthorizedKeysDeployCommand(publicKey: string): string;
//# sourceMappingURL=key-gen.d.ts.map