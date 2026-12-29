/**
 * Streaming SSH exec over the shared connection pool.
 * Supports stdin piping (to avoid shell-length and quoting hazards), incremental
 * stdout/stderr streaming, idle + hard timeouts, hard byte caps, and abort teardown.
 */
import { type PoolEngine } from './connection-pool.ts';
import type { OverflowStore } from './overflow-store.ts';
export interface StreamExecOptions {
    /** Data written to the remote command stdin before closing stdin. */
    stdin?: string | Buffer;
    /** Hard wall-clock timeout in ms; 0 disables the wall timer. Default 30_000. */
    timeoutMs?: number;
    /** Resets on each stdout/stderr chunk; catches stalled remote processes. Default 0 (disabled). */
    idleTimeoutMs?: number;
    /** Cap buffered stdout bytes when collectStdout is true. Default 8 MiB. */
    maxStdoutBytes?: number;
    /** Cap buffered stderr bytes. Default 128 KiB. */
    maxStderrBytes?: number;
    /** Buffer stdout chunks into result.stdout. Set false for pure live streams. Default true. */
    collectStdout?: boolean;
    /** Retry attempts for broken pooled sockets; default 1 to avoid replaying side effects. */
    attempts?: number;
    signal?: AbortSignal;
    onStdout?: (chunk: Buffer) => void;
    onStderr?: (chunk: Buffer) => void;
    overflow?: {
        store: OverflowStore;
        toolCallId?: string;
    };
}
export interface StreamExecResult {
    success: boolean;
    exitCode: number | null;
    timedOut: boolean;
    cancelled: boolean;
    stdout: Buffer;
    stderr: string;
    durationMs: number;
    truncated: boolean;
    stdoutOverflowPath?: string;
    stderrOverflowPath?: string;
    error?: string;
}
export interface ExecChannel {
    write(data: string | Buffer): boolean;
    end(): void;
    close(): void;
    readonly closed: boolean;
    onData(listener: (chunk: Buffer) => void): void | (() => void);
    onStderr(listener: (chunk: Buffer) => void): void | (() => void);
    onError(listener: (error: Error) => void): void | (() => void);
    onClose(listener: (code: number | null) => void): void | (() => void);
}
export interface OpenExecChannelOptions {
    signal?: AbortSignal;
}
export declare function execStreamCommand(engine: PoolEngine, alias: string, command: string, options?: StreamExecOptions): Promise<StreamExecResult>;
/**
 * Open a long-lived exec channel on the pooled connection. One in-flight pool slot is
 * held until the channel closes so the idle sweep cannot drop the transport underneath it.
 * Interactive commands are never replayed: the channel is opened with a single attempt.
 */
export declare function openExecChannelCommand(engine: PoolEngine, alias: string, command: string, options?: OpenExecChannelOptions): Promise<ExecChannel>;
//# sourceMappingURL=stream-exec.d.ts.map