import type { SshEngine } from './engine.ts';
import type { SshAuthKind, SshHostSummary } from './protocol.ts';
import { OverflowStore } from './engine/overflow-store.ts';
/**
 * Validates a local file path for ssh_upload / ssh_download:
 * 1. Must be a non-empty absolute path without null bytes or UNC/device prefixes.
 * 2. Always blocks sensitive credential/config dirs (~/.ssh, ~/.dsh, $DSH_HOME, system dirs).
 * 3. Enforces configured localTransferRoots when non-empty, or default safe boundaries (home, tmp, cwd).
 */
export declare function validateLocalTransferPath(localPath: string, allowedRoots?: readonly string[]): string;
/**
 * Redacts common secret patterns (private key blocks, bearer/basic tokens,
 * API key prefixes, URL credentials, and *_KEY/*_SECRET/*_PASSWORD env assignments).
 */
export declare function redactSecrets(input: string): string;
/** Agent host row; ProxyCommand is reduced to a boolean because its text may embed credentials. */
export interface AgentHostRow {
    alias: string;
    host: string;
    port: number;
    user: string;
    auth: SshAuthKind;
    keyReady: boolean;
    proxyJump: string[];
    proxyCommandConfigured: boolean;
    forwardAgent: boolean;
    description?: string;
    environment?: string;
    tags: string[];
    location?: string;
    createdAt: number;
    updatedAt: number;
}
export declare function toAgentHostRow(host: SshHostSummary): AgentHostRow;
export declare const SSH_EXEC_INLINE_MAX_BYTES: number;
export interface SshOutputToolOptions {
    readonly maxInlineBytes?: number;
    readonly overflowStore?: OverflowStore;
    readonly shouldRedact?: () => boolean;
}
export interface SshTransferToolOptions {
    readonly getAllowedRoots?: () => readonly string[];
}
export declare function sshListTool(engine: SshEngine): import("@deepseek-ai/dsh-tools").ToolDefinition;
export declare function sshExecTool(engine: SshEngine, options?: SshOutputToolOptions): import("@deepseek-ai/dsh-tools").ToolDefinition;
export declare function sshUploadTool(engine: SshEngine, options?: SshTransferToolOptions): import("@deepseek-ai/dsh-tools").ToolDefinition;
export declare function sshDownloadTool(engine: SshEngine, options?: SshTransferToolOptions): import("@deepseek-ai/dsh-tools").ToolDefinition;
export declare function sshTunnelTool(engine: SshEngine): import("@deepseek-ai/dsh-tools").ToolDefinition;
export declare function sshClusterTool(engine: SshEngine, options?: SshOutputToolOptions): import("@deepseek-ai/dsh-tools").ToolDefinition;
//# sourceMappingURL=tools.d.ts.map