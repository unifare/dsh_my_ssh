import { type SFTPWrapper } from 'ssh2';
import type { RemoteDirEntry, TransferProgress } from '../protocol.ts';
import { type PoolEngine } from './connection-pool.ts';
export declare function mapWithConcurrency<T, R>(items: readonly T[], concurrency: number, worker: (item: T, index: number) => Promise<R>): Promise<R[]>;
export declare function walkLocalDir(root: string): string[];
export declare function upload(engine: PoolEngine, alias: string, localPath: string, remotePath: string, recursive: boolean, onProgress?: (progress: TransferProgress) => void): Promise<{
    bytes: number;
    files: number;
}>;
export declare function download(engine: PoolEngine, alias: string, remotePath: string, localPath: string, onProgress?: (progress: TransferProgress) => void, maxBytes?: number): Promise<{
    bytes: number;
}>;
export declare function ls(engine: PoolEngine, alias: string, path: string): Promise<RemoteDirEntry[]>;
/** Create a remote directory chain with a stat fast path and an in-flight promise cache. */
export declare function ensureRemoteDir(sftp: SFTPWrapper, remote: string, ensuredDirs?: Map<string, Promise<void>>): Promise<void>;
export declare function fastTransfer(sftp: SFTPWrapper, kind: 'put' | 'get', src: string, dst: string, concurrency: number, onProgress?: (progress: TransferProgress) => void, fileSize?: number): Promise<void>;
//# sourceMappingURL=sftp.d.ts.map