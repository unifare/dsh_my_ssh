/**
 * Every route executes remote operations and must pass the strict loopback and
 * same-origin fence (or Host connection trust when trustHostConnection is explicitly enabled).
 */
import type { WebRoute, WebUpgradeRoute } from '@deepseek-ai/dsh-host-webserver';
import type { SshEngine } from './engine.ts';
import { TerminalSessionRegistry } from './engine/terminal-sessions.ts';
import { type HostConnectionReader } from './connection-trust.ts';
import type { HostStore } from './store.ts';
export interface SshRoutesDeps {
    store: HostStore;
    engine: SshEngine;
    /** Host connection trust decision, read afresh for every request. */
    connection?: HostConnectionReader;
    /** Explicit opt-in to consult Host connection trust beyond strict loopback; defaults to false. */
    trustHostConnection?: () => boolean;
    stagingDir?: string;
    maxUploadBytes?: number;
    maxDownloadBytes?: number;
}
export declare function makeRoutes(deps: SshRoutesDeps): {
    routes: WebRoute[];
    upgrade: WebUpgradeRoute;
    terminalSessions: TerminalSessionRegistry;
};
//# sourceMappingURL=routes.d.ts.map