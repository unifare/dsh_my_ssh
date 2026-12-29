import type { Context } from '@deepseek-ai/cordis';
import z from '@deepseek-ai/schemastery';
import { SshEngine } from './engine.ts';
import type { HostKeyPolicy } from './protocol.ts';
import { type DshSshService } from './service.ts';
import { HostStore } from './store.ts';
export declare const name = "ssh";
export declare const inject: string[];
declare module '@deepseek-ai/cordis' {
    interface Events {
        /**
         * Volatile config values were committed into the running instance without a remount.
         * @param paths - the changed config paths, as key arrays.
         * @mode emit
         */
        'loader/volatile-update'(paths: readonly (readonly string[])[]): void;
    }
}
export interface Config {
    /** Announce the SSH tools and Host store to agents; off by default to keep prompts clean. */
    announceToAgent?: boolean;
    /** Master switch for routes, tools, and the prompt section. */
    enabled?: boolean;
    /** xterm font family; empty defers to the plugin CSS hook, official code token, then fallback. */
    terminalFontFamily?: string;
    /** Pre-ready connect, key-exchange, and authentication ceiling; raise it for slow PAM/LDAP hosts. */
    connectTimeoutMs?: number;
    /** Allow executing ProxyCommand shell commands from host configs; off by default. */
    allowProxyCommand?: boolean;
    /** Allow Host connection authentication to bypass the strict loopback + same-origin fence; off by default. */
    trustHostConnection?: boolean;
    /** SSH host key verification policy ('tofu' trusts on first use, 'strict' requires pre-trusted or approved keys, 'off' skips unknown-key rejection). */
    hostKeyPolicy?: HostKeyPolicy;
    /** Optional allowlist of local directory roots for ssh_upload and ssh_download; empty uses default safe boundaries (home, tmp, cwd). */
    localTransferRoots?: string[];
    /** Redact common secret patterns from ssh_exec and ssh_cluster output; on by default. */
    redactToolOutput?: boolean;
    /** Enable agent remote command execution tools (ssh_exec, ssh_cluster); on by default. */
    enableExecTools?: boolean;
    /** Enable agent file transfer and port-forwarding tools (ssh_upload, ssh_download, ssh_tunnel); on by default. */
    enableWriteTools?: boolean;
}
/** Stable reference a volatile config field updates in place. */
interface ConfigRef<T> {
    get(): T;
}
/** A live volatile reference, or a plain value from a hand-built context. */
type ConfigField<T> = ConfigRef<T> | T;
export interface ResolvedConfig {
    announceToAgent?: ConfigField<boolean>;
    enabled?: ConfigField<boolean>;
    terminalFontFamily?: ConfigField<string>;
    connectTimeoutMs?: ConfigField<number>;
    allowProxyCommand?: ConfigField<boolean>;
    trustHostConnection?: ConfigField<boolean>;
    hostKeyPolicy?: ConfigField<HostKeyPolicy>;
    localTransferRoots?: ConfigField<string[]>;
    redactToolOutput?: ConfigField<boolean>;
    enableExecTools?: ConfigField<boolean>;
    enableWriteTools?: ConfigField<boolean>;
}
/**
 * The Host derives this entry's settings form from this schema. Every field is
 * volatile so edits reach the running instance without a remount.
 */
export declare const Config: z<Schemastery.ObjectS<NoInfer<{
    announceToAgent: z<boolean, boolean, "volatile-defined">;
    enabled: z<boolean, boolean, "volatile-defined">;
    terminalFontFamily: z<string, string, "volatile-defined">;
    connectTimeoutMs: z<number, number, "volatile-defined">;
    allowProxyCommand: z<boolean, boolean, "volatile-defined">;
    trustHostConnection: z<boolean, boolean, "volatile-defined">;
    hostKeyPolicy: z<"tofu" | "strict" | "off", "tofu" | "strict" | "off", "volatile-defined">;
    localTransferRoots: z<NoInfer<string[]>, NoInfer<string[]>, "volatile-defined">;
    redactToolOutput: z<boolean, boolean, "volatile-defined">;
    enableExecTools: z<boolean, boolean, "volatile-defined">;
    enableWriteTools: z<boolean, boolean, "volatile-defined">;
}>>, Schemastery.ObjectT<NoInfer<{
    announceToAgent: z<boolean, boolean, "volatile-defined">;
    enabled: z<boolean, boolean, "volatile-defined">;
    terminalFontFamily: z<string, string, "volatile-defined">;
    connectTimeoutMs: z<number, number, "volatile-defined">;
    allowProxyCommand: z<boolean, boolean, "volatile-defined">;
    trustHostConnection: z<boolean, boolean, "volatile-defined">;
    hostKeyPolicy: z<"tofu" | "strict" | "off", "tofu" | "strict" | "off", "volatile-defined">;
    localTransferRoots: z<NoInfer<string[]>, NoInfer<string[]>, "volatile-defined">;
    redactToolOutput: z<boolean, boolean, "volatile-defined">;
    enableExecTools: z<boolean, boolean, "volatile-defined">;
    enableWriteTools: z<boolean, boolean, "volatile-defined">;
}>>, "plain">;
export declare const SSH_GUIDANCE = "\u672C\u673A\u5DF2\u5B89\u88C5 dsh-ssh \u63D2\u4EF6\uFF08DSH \u8FDC\u7A0B SSH \u8FD0\u7EF4\uFF09\uFF1A\u4FA7\u8FB9\u680F\u300CSSH\u300D\u5165\u53E3\u3002\u80FD\u529B\uFF1A\u4E3B\u673A\u914D\u7F6E\u5B58 $DSH_HOME/dsh-ssh.json\uFF08\u9ED8\u8BA4 ~/.dsh\uFF09\uFF08\u53EF\u4ECE ~/.ssh/config \u5BFC\u5165\uFF09\uFF1B\u6301\u4E45\u8FDE\u63A5\u6C60\u590D\u7528\u957F\u8FDE\u63A5\uFF08\u7A7A\u95F2 30 \u5206\u949F\u81EA\u52A8\u65AD\u5F00\uFF09\uFF1Bssh_list \u5217\u51FA\u4E3B\u673A\u3001ssh_exec \u6267\u884C\u8FDC\u7A0B\u547D\u4EE4\u3001ssh_upload/ssh_download \u4F20\u8F93\u6587\u4EF6\u3001ssh_tunnel \u672C\u5730\u7AEF\u53E3\u8F6C\u53D1\uFF08\u8BBF\u95EE\u8FDC\u7A0B\u6570\u636E\u5E93/\u5185\u7F51\u670D\u52A1\uFF09\u3001ssh_cluster \u6309 aliases/environment/tags \u81F3\u5C11\u4E00\u79CD\u975E\u7A7A selector \u7B5B\u9009\u540E\u96C6\u7FA4\u5E76\u53D1\u6267\u884C\uFF1B\u652F\u6301\u5BC6\u94A5/\u5BC6\u7801/ssh-agent \u8BA4\u8BC1\u3001passphrase \u5BC6\u94A5\u3001ProxyJump \u8DF3\u677F\u673A\u4E0E\u53EF\u9009 ProxyCommand\uFF08\u9ED8\u8BA4\u5173\u95ED\uFF09\uFF1BWeb \u7EC8\u7AEF\u8D70 WebSocket\uFF1B\u652F\u6301 SSH \u4E3B\u673A\u6307\u7EB9\u6821\u9A8C\uFF08known_hosts\uFF09\u3002\u9650\u5236\uFF1A\u4E3B\u673A\u64CD\u4F5C\u7531\u7528\u6237\u5728 GUI \u4E2D\u914D\u7F6E\u540E agent \u65B9\u53EF\u4F7F\u7528\uFF1B\u5BC6\u7801\u3001\u5BC6\u94A5\u53E3\u4EE4\u4E0E\u5BFC\u5165\u7684\u79C1\u94A5\u6B63\u6587\u7531\u7CFB\u7EDF\u94A5\u5319\u4E32\u4E2D\u7684\u4E3B\u5BC6\u94A5\u52A0\u5BC6\uFF0C\u914D\u7F6E\u6587\u4EF6\u53EA\u5B58\u5BC6\u6587\uFF1Bssh_upload/ssh_download \u53D7\u672C\u5730\u8DEF\u5F84\u767D\u540D\u5355\u4E0E\u654F\u611F\u76EE\u5F55\u62E6\u622A\u9650\u5236\uFF1B\u547D\u4EE4\u8F93\u51FA\u9ED8\u8BA4\u5F00\u542F\u5E38\u89C1\u5BC6\u94A5/\u53E3\u4EE4\u8131\u654F\uFF0C\u8D85\u957F\u90E8\u5206\u6309\u9608\u503C\u622A\u65AD\u5E76\u843D\u5BBF\u4E3B\u672C\u673A overflow \u6587\u4EF6\u56DE\u4F20\u8DEF\u5F84\u6307\u9488\uFF1B\u65AD\u7EBF\u91CD\u8FDE\u53EF\u80FD\u91CD\u653E\u975E\u5E42\u7B49\u547D\u4EE4\uFF1B\u4F20\u8F93/\u6267\u884C\u6D88\u8017\u771F\u5B9E\u8FDC\u7A0B\u8D44\u6E90\uFF0C\u5148\u786E\u8BA4\u518D\u64CD\u4F5C\u3002\u8DEF\u5F84\u533A\u5206\uFF1A\u672C\u673A\uFF08dsh host\uFF09\u4E0A\u7684\u6587\u4EF6\u4E0E\u547D\u4EE4\u4E00\u5F8B\u7528\u672C\u5730\u5DE5\u5177\uFF08read / write / edit / bash\uFF09\uFF0Cssh_* \u5DE5\u5177\u53EA\u9488\u5BF9\u8FDC\u7A0B\u4E3B\u673A\u4E0A\u7684\u8DEF\u5F84\u3002\u7528\u6237\u63D0\u5230\u300CSSH / \u8FDC\u7A0B\u670D\u52A1\u5668 / \u670D\u52A1\u5668\u64CD\u4F5C / \u8DF3\u677F\u673A / \u96A7\u9053 / \u90E8\u7F72 / \u4E0A\u4F20\u4E0B\u8F7D\u300D\u65F6\u5373\u6307\u672C\u63D2\u4EF6\uFF0C\u8BF7\u636E\u6B64\u534F\u4F5C\u3002";
/** Forward to the existing engine so consumers share one Host store and connection pool. */
export declare function createService(engine: SshEngine): DshSshService;
export declare function createApply(createStore?: () => HostStore): (ctx: Context, config?: ResolvedConfig) => void;
export declare const apply: (ctx: Context, config?: ResolvedConfig) => void;
export {};
//# sourceMappingURL=index.d.ts.map