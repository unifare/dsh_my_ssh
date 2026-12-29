import { type SshKey } from '../locales.ts';
import type { SshApi } from '../api.ts';
import type { SshHostSummary } from '../../protocol.ts';
import { type ReactNode } from 'react';
export type TranslateValues = Record<string, string | number>;
/** Pick the dictionary from the document language at call time. */
export declare function dictionary(): Record<string, string>;
/** Wire the SDK translator, or restore the document-language fallback with undefined. */
export declare function setRuntimeTranslate(t: ((key: SshKey, values?: TranslateValues) => string) | undefined): void;
export declare function tt(key: SshKey, values?: TranslateValues): string;
export declare function errorMessage(error: unknown): string;
export declare function usePanelHosts(api: SshApi, setError: (message: string) => void): SshHostSummary[];
export declare function ModalFormFooter({ saving, onClose, onSave }: {
    saving: boolean;
    onClose: () => void;
    onSave: () => Promise<void>;
}): ReactNode;
/** Last-resort terminal font stack when neither settings nor CSS names one. */
export declare const TERMINAL_FONT_FALLBACK = "Menlo, Consolas, \"Liberation Mono\", monospace";
/** Live terminal-font setting source; changes apply without a remount. */
export interface TerminalFontSource {
    /** Current family, or undefined while unset or unloaded. */
    get(): string | undefined;
    subscribe(listener: () => void): () => void;
}
/**
 * xterm reads fonts from its options, so resolve the first non-empty value from
 * the plugin setting, the dedicated CSS hook, the official code-font token,
 * then the built-in fallback.
 */
export declare function resolveTerminalFontFamily(override?: string): string;
//# sourceMappingURL=helpers.d.ts.map