export declare const DEFAULT_KEEP_TOOL_CALLS = 3;
export declare const DEFAULT_OVERFLOW_MAX_BYTES: number;
export interface OverflowGroupPlan {
    readonly key: string;
    readonly bytes: number;
}
export declare function planToolCallGroupCleanup(groups: readonly OverflowGroupPlan[], options?: {
    keepToolCalls?: number;
    minClearBytes?: number;
}): string[];
export interface OverflowStoreOptions {
    readonly dir?: string;
    readonly keepToolCalls?: number;
    readonly minClearBytes?: number;
    readonly maxFileBytes?: number;
    readonly labelPrefix?: string;
}
export interface SpillHandle {
    readonly filePath: string;
    write(chunk: string | Buffer): boolean;
    commit(toolCallId?: string): string | undefined;
    discard(): void;
}
export declare class OverflowStore {
    #private;
    constructor(options?: OverflowStoreOptions);
    get directory(): string | undefined;
    get trackedFileCount(): number;
    get trackedGroupCount(): number;
    save(toolCallId: string | undefined, label: string, content: string | Buffer): string | undefined;
    openSpill(label: string): SpillHandle | undefined;
    prune(options?: {
        keepToolCalls?: number;
        minClearBytes?: number;
    }): string[];
    dispose(): void;
    private cleanupSync;
}
export declare function tailBoundUtf8(text: string, maxBytes: number): {
    text: string;
    truncated: boolean;
    totalBytes: number;
};
//# sourceMappingURL=overflow-store.d.ts.map