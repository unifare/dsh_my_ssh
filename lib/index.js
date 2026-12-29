import z from "@deepseek-ai/schemastery";
import { createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, scryptSync } from "node:crypto";
import { chmodSync, closeSync, createReadStream, createWriteStream, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmdirSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { isAbsolute as isAbsolute$1, join as join$1 } from "node:path/posix";
import { StringDecoder } from "node:string_decoder";
import { Client } from "ssh2";
import { Entry } from "@napi-rs/keyring";
import { spawn } from "node:child_process";
import { Duplex } from "node:stream";
import { createServer } from "node:net";
import { unlink } from "node:fs/promises";
import { WebSocket, WebSocketServer } from "ws";
import { defineTool } from "@deepseek-ai/dsh-tools";
//#region src/dsh-home.ts
/** Resolves DSH_HOME and DSH_AGENTS_HOME from non-blank environment overrides, then platform home fallbacks matching @deepseek-ai/dsh-home-paths. */
function expandHome$1(path, home = homedir()) {
	const j = home.startsWith("/") ? join$1 : join;
	if (path === "~") return home;
	if (path.startsWith("~/") || path.startsWith("~\\")) return j(home, path.slice(2));
	return path;
}
function resolveUserRoot(envValue, defaultDirName, home) {
	const isPosix = home.startsWith("/");
	const j = isPosix ? join$1 : join;
	const isAbs = isPosix ? isAbsolute$1 : isAbsolute;
	if (envValue !== void 0 && envValue.trim() !== "") {
		const expanded = expandHome$1(envValue.trim(), home);
		return isAbs(expanded) ? expanded : j(process.cwd(), expanded);
	}
	return j(home, defaultDirName);
}
function resolveDshHome(env = process.env, home = homedir()) {
	return resolveUserRoot(env.DSH_HOME, ".dsh", home);
}
function dshHome() {
	return resolveDshHome();
}
//#endregion
//#region src/known-hosts.ts
/**
* SSH host key verification against `~/.ssh/known_hosts` and `$DSH_HOME/dsh-ssh-known-hosts.json`.
* Computes OpenSSH SHA256 fingerprints, enforces `tofu` / `strict` / `off` policies,
* records pending/trusted entries for UI management, and ALWAYS rejects changed/revoked keys.
*/
const FORMAT_VERSION$1 = 1;
function knownHostsStorePath() {
	return join(dshHome(), "dsh-ssh-known-hosts.json");
}
function sshKnownHostsPath() {
	return join(homedir(), ".ssh", "known_hosts");
}
/** Canonical host key identifier matching OpenSSH (`host` for port 22, `[host]:port` otherwise). */
function formatHostKey(host, port = 22) {
	const normalizedHost = host.trim().toLowerCase();
	return port === 22 ? normalizedHost : `[${normalizedHost}]:${port}`;
}
/** Compute OpenSSH-compatible SHA256 fingerprint (`SHA256:<base64 without trailing '='>`). */
function computeHostKeyFingerprint(key) {
	return "SHA256:" + createHash("sha256").update(key).digest("base64").replace(/=+$/, "");
}
/** Parse the SSH wire-format key algorithm name (e.g. `ssh-ed25519`, `ssh-rsa`). */
function parseHostKeyType(key) {
	if (key.length < 4) return "unknown";
	const len = key.readUInt32BE(0);
	if (len <= 0 || len > 128 || 4 + len > key.length) return "unknown";
	const name = key.subarray(4, 4 + len).toString("utf8");
	return /^[\x21-\x7e]+$/.test(name) ? name : "unknown";
}
function matchHashedPattern(pattern, target) {
	if (!pattern.startsWith("|1|")) return false;
	const parts = pattern.slice(3).split("|");
	if (parts.length !== 2) return false;
	const [saltB64, hashB64] = parts;
	if (!saltB64 || !hashB64) return false;
	try {
		return createHmac("sha1", Buffer.from(saltB64, "base64")).update(target, "utf8").digest("base64") === hashB64;
	} catch {
		return false;
	}
}
function matchSshKnownHostPatterns(patterns, host, port) {
	const canonical = formatHostKey(host, port);
	const bare = host.trim().toLowerCase();
	for (const rawPattern of patterns) {
		if (rawPattern.startsWith("!")) continue;
		if (rawPattern.startsWith("|1|")) {
			if (matchHashedPattern(rawPattern, canonical)) return true;
			continue;
		}
		const lower = rawPattern.toLowerCase();
		if (lower === canonical) return true;
		if (port === 22 && lower === bare) return true;
	}
	return false;
}
function parseSshKnownHostsFile(filePath) {
	if (!existsSync(filePath)) return [];
	let content;
	try {
		content = readFileSync(filePath, "utf8");
	} catch {
		return [];
	}
	const lines = [];
	for (const rawLine of content.split(/\r?\n/)) {
		const trimmed = rawLine.trim();
		if (trimmed === "" || trimmed.startsWith("#")) continue;
		const tokens = trimmed.split(/\s+/);
		let idx = 0;
		let marker;
		if (tokens[0]?.startsWith("@")) {
			marker = tokens[0].toLowerCase();
			idx = 1;
		}
		const hostField = tokens[idx];
		const keyType = tokens[idx + 1];
		const keyBase64 = tokens[idx + 2];
		if (!hostField || !keyType || !keyBase64) continue;
		try {
			const keyBuf = Buffer.from(keyBase64, "base64");
			if (keyBuf.length === 0) continue;
			lines.push({
				marker,
				patterns: hostField.split(",").filter(Boolean),
				keyType,
				fingerprint: computeHostKeyFingerprint(keyBuf)
			});
		} catch {
			continue;
		}
	}
	return lines;
}
function isKnownHostEntry(value) {
	if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
	const e = value;
	return typeof e.hostKey === "string" && e.hostKey !== "" && typeof e.host === "string" && e.host !== "" && typeof e.port === "number" && Number.isInteger(e.port) && e.port >= 1 && e.port <= 65535 && typeof e.keyType === "string" && typeof e.fingerprint === "string" && e.fingerprint !== "" && (e.status === "trusted" || e.status === "pending") && (e.source === "tofu" || e.source === "manual" || e.source === "ssh_known_hosts") && typeof e.addedAt === "number" && typeof e.updatedAt === "number";
}
var KnownHostsStore = class {
	path;
	sshKnownHostsOverride;
	constructor(path, sshKnownHostsOverride) {
		this.path = resolve(path ?? knownHostsStorePath());
		this.sshKnownHostsOverride = sshKnownHostsOverride;
	}
	list() {
		return [...this.load().entries];
	}
	find(hostKey) {
		const normalized = hostKey.trim().toLowerCase();
		return this.load().entries.find((entry) => entry.hostKey.toLowerCase() === normalized);
	}
	/** Add or update a trusted host key entry. */
	trust(input) {
		const host = input.host.trim();
		if (host === "") throw new Error("host is required");
		const port = input.port ?? 22;
		if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("port must be an integer in 1..65535");
		const fingerprint = input.fingerprint.trim();
		if (fingerprint === "") throw new Error("fingerprint is required");
		const hostKey = formatHostKey(host, port);
		const file = this.load();
		const now = Date.now();
		const existingIndex = file.entries.findIndex((e) => e.hostKey === hostKey);
		const entry = {
			hostKey,
			host,
			port,
			keyType: input.keyType?.trim() || "unknown",
			fingerprint,
			status: "trusted",
			source: input.source ?? "manual",
			addedAt: existingIndex >= 0 ? file.entries[existingIndex].addedAt : now,
			updatedAt: now
		};
		const entries = existingIndex >= 0 ? file.entries.map((e, i) => i === existingIndex ? entry : e) : [...file.entries, entry];
		this.save({
			version: FORMAT_VERSION$1,
			entries
		});
		return entry;
	}
	/** Approve a pending host key entry (optionally verifying its fingerprint). */
	approve(hostKey, expectedFingerprint) {
		const normalized = hostKey.trim().toLowerCase();
		const file = this.load();
		const index = file.entries.findIndex((e) => e.hostKey.toLowerCase() === normalized);
		if (index < 0) throw new Error(`known host '${hostKey}' not found`);
		const existing = file.entries[index];
		if (expectedFingerprint !== void 0 && existing.fingerprint !== expectedFingerprint.trim()) throw new Error(`fingerprint mismatch for '${hostKey}': expected ${existing.fingerprint}, got ${expectedFingerprint}`);
		const updated = {
			...existing,
			status: "trusted",
			updatedAt: Date.now()
		};
		const entries = file.entries.map((e, i) => i === index ? updated : e);
		this.save({
			version: FORMAT_VERSION$1,
			entries
		});
		return updated;
	}
	/** Remove a known host entry by hostKey. */
	remove(hostKey) {
		const normalized = hostKey.trim().toLowerCase();
		const file = this.load();
		const next = file.entries.filter((e) => e.hostKey.toLowerCase() !== normalized);
		if (next.length === file.entries.length) return false;
		this.save({
			version: FORMAT_VERSION$1,
			entries: next
		});
		return true;
	}
	/**
	* Verify a server's raw SSH public key against `~/.ssh/known_hosts` and
	* `$DSH_HOME/dsh-ssh-known-hosts.json`.
	*
	* - ALWAYS rejects `@revoked` keys and changed/mismatched keys.
	* - `tofu`: trusts and persists unknown keys on first use.
	* - `strict`: records unknown keys as `pending` for UI approval and rejects the connection.
	* - `off`: allows unknown keys (still rejects mismatched/revoked keys).
	*/
	verify(host, port, key, policy = "tofu") {
		const hostKey = formatHostKey(host, port);
		const keyType = parseHostKeyType(key);
		const fingerprint = computeHostKeyFingerprint(key);
		const systemLines = parseSshKnownHostsFile(this.sshKnownHostsOverride ?? sshKnownHostsPath());
		const matchingSystemLines = [];
		for (const line of systemLines) {
			if (!matchSshKnownHostPatterns(line.patterns, host, port)) continue;
			if (line.marker === "@revoked" && line.fingerprint === fingerprint) return {
				ok: false,
				reason: "revoked",
				hostKey,
				keyType,
				fingerprint,
				error: `SSH host key for ${hostKey} is revoked (${keyType} ${fingerprint}).`
			};
			if (line.marker === void 0) matchingSystemLines.push(line);
		}
		const file = this.load();
		const existing = file.entries.find((e) => e.hostKey === hostKey);
		if (existing !== void 0 && existing.status === "trusted") {
			if (existing.fingerprint === fingerprint) return {
				ok: true,
				reason: "trusted",
				hostKey,
				keyType,
				fingerprint
			};
			return {
				ok: false,
				reason: "mismatch",
				hostKey,
				keyType,
				fingerprint,
				expectedFingerprint: existing.fingerprint,
				error: `SSH host key verification failed for ${hostKey}: REMOTE HOST IDENTIFICATION HAS CHANGED! Expected ${existing.fingerprint}, got ${fingerprint}.`
			};
		}
		if (matchingSystemLines.length > 0) {
			if (matchingSystemLines.some((line) => line.fingerprint === fingerprint)) return {
				ok: true,
				reason: "trusted",
				hostKey,
				keyType,
				fingerprint
			};
			const expected = matchingSystemLines[0].fingerprint;
			return {
				ok: false,
				reason: "mismatch",
				hostKey,
				keyType,
				fingerprint,
				expectedFingerprint: expected,
				error: `SSH host key verification failed for ${hostKey}: REMOTE HOST IDENTIFICATION HAS CHANGED! Expected ${expected} (from ~/.ssh/known_hosts), got ${fingerprint}.`
			};
		}
		if (policy === "off") return {
			ok: true,
			reason: "policy-off",
			hostKey,
			keyType,
			fingerprint
		};
		const now = Date.now();
		if (policy === "tofu") {
			const entry = {
				hostKey,
				host: host.trim(),
				port,
				keyType,
				fingerprint,
				status: "trusted",
				source: "tofu",
				addedAt: existing?.addedAt ?? now,
				updatedAt: now
			};
			const entries = existing !== void 0 ? file.entries.map((e) => e.hostKey === hostKey ? entry : e) : [...file.entries, entry];
			this.save({
				version: FORMAT_VERSION$1,
				entries
			});
			return {
				ok: true,
				reason: "tofu-trusted",
				hostKey,
				keyType,
				fingerprint
			};
		}
		const pendingEntry = {
			hostKey,
			host: host.trim(),
			port,
			keyType,
			fingerprint,
			status: "pending",
			source: "manual",
			addedAt: existing?.addedAt ?? now,
			updatedAt: now
		};
		const entries = existing !== void 0 ? file.entries.map((e) => e.hostKey === hostKey ? pendingEntry : e) : [...file.entries, pendingEntry];
		this.save({
			version: FORMAT_VERSION$1,
			entries
		});
		return {
			ok: false,
			reason: "unknown",
			hostKey,
			keyType,
			fingerprint,
			error: `SSH host key for ${hostKey} is not trusted (${keyType} ${fingerprint}). Approve this fingerprint in Known Hosts to connect.`
		};
	}
	load() {
		if (!existsSync(this.path)) return {
			version: FORMAT_VERSION$1,
			entries: []
		};
		try {
			const parsed = JSON.parse(readFileSync(this.path, "utf8"));
			if (typeof parsed !== "object" || parsed === null || !Array.isArray(parsed.entries)) return {
				version: FORMAT_VERSION$1,
				entries: []
			};
			return {
				version: FORMAT_VERSION$1,
				entries: parsed.entries.filter(isKnownHostEntry)
			};
		} catch {
			return {
				version: FORMAT_VERSION$1,
				entries: []
			};
		}
	}
	save(file) {
		const dir = dirname(this.path);
		if (!existsSync(dir)) mkdirSync(dir, {
			recursive: true,
			mode: 448
		});
		const tmp = `${this.path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
		try {
			writeFileSync(tmp, JSON.stringify(file, null, 2) + "\n", {
				encoding: "utf8",
				mode: 384
			});
			renameSync(tmp, this.path);
		} catch (error) {
			try {
				unlinkSync(tmp);
			} catch {}
			throw error;
		}
	}
};
//#endregion
//#region src/secret-vault.ts
const KEYRING_SERVICE = "dsh-ssh";
const KEYRING_ACCOUNT = "master-key-v1";
const KEY_BYTES$1 = 32;
const IV_BYTES$1 = 12;
const TAG_BYTES = 16;
function isSecretEnvelope(value) {
	if (typeof value !== "object" || value === null) return false;
	const envelope = value;
	return envelope.version === 1 && envelope.algorithm === "aes-256-gcm" && typeof envelope.iv === "string" && typeof envelope.tag === "string" && typeof envelope.ciphertext === "string";
}
function systemSecretKeyStore() {
	let entry;
	const open = () => {
		entry ??= new Entry(KEYRING_SERVICE, KEYRING_ACCOUNT, process.platform === "linux" ? { linux: { store: "secret-service" } } : void 0);
		return entry;
	};
	return {
		read: () => open().getPassword(),
		write: (value) => {
			open().setPassword(value);
		}
	};
}
function keyringFailure(action, error, platform = process.platform) {
	const message = error instanceof Error ? error.message : String(error);
	return /* @__PURE__ */ new Error(`system keychain ${action} failed: ${message}${platform === "linux" ? "; dsh-ssh needs the Linux Secret Service for stored credentials (host metadata remains readable)" : ""}`);
}
var KeyringSecretVault = class {
	store;
	key;
	constructor(store = systemSecretKeyStore()) {
		this.store = store;
	}
	encrypt(value, context) {
		const iv = randomBytes(IV_BYTES$1);
		const cipher = createCipheriv("aes-256-gcm", this.masterKey(true), iv);
		cipher.setAAD(Buffer.from(context, "utf8"));
		const ciphertext = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
		return {
			version: 1,
			algorithm: "aes-256-gcm",
			iv: iv.toString("base64"),
			tag: cipher.getAuthTag().toString("base64"),
			ciphertext: ciphertext.toString("base64")
		};
	}
	decrypt(envelope, context) {
		const iv = Buffer.from(envelope.iv, "base64");
		const tag = Buffer.from(envelope.tag, "base64");
		if (iv.length !== IV_BYTES$1 || tag.length !== TAG_BYTES) throw new Error("stored SSH secret envelope is invalid");
		try {
			const decipher = createDecipheriv("aes-256-gcm", this.masterKey(false), iv);
			decipher.setAAD(Buffer.from(context, "utf8"));
			decipher.setAuthTag(tag);
			return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64")), decipher.final()]).toString("utf8");
		} catch (error) {
			if (error instanceof Error && error.message.startsWith("system keychain")) throw error;
			throw new Error("stored SSH secret cannot be decrypted; re-enter it or restore the system keychain master key", { cause: error });
		}
	}
	masterKey(create) {
		if (this.key !== void 0) return this.key;
		let encoded;
		try {
			encoded = this.store.read();
		} catch (error) {
			throw keyringFailure("read", error);
		}
		if (encoded === null) {
			if (!create) throw new Error("system keychain has no dsh-ssh master key; stored SSH secrets cannot be decrypted");
			const created = randomBytes(KEY_BYTES$1);
			try {
				this.store.write(created.toString("base64"));
			} catch (error) {
				throw keyringFailure("write", error);
			}
			this.key = created;
			return created;
		}
		const decoded = Buffer.from(encoded, "base64");
		if (decoded.length !== KEY_BYTES$1 || decoded.toString("base64") !== encoded) throw new Error("system keychain contains an invalid dsh-ssh master key");
		this.key = decoded;
		return decoded;
	}
};
//#endregion
//#region src/ssh-config.ts
/**
* Minimal importer: expand Include, skip Match, use the first Host pattern,
* support `~` and segment globs, resolve relative includes against the root
* config directory, and never read one file twice.
*/
/** Bound Include recursion so cycles and runaway chains stop. */
const MAX_INCLUDE_DEPTH = 16;
const LINE_RE = /^([A-Za-z0-9_-]+)\s+(.+)$/;
function expandTilde(path) {
	if (path === "~") return homedir();
	if (path.startsWith("~/")) return join(homedir(), path.slice(2));
	return path;
}
function segmentMatcher(segment) {
	const escaped = segment.replace(/[.+^${}()|[\]\\]/g, "\\$&");
	return new RegExp("^" + escaped.replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
}
/** Match whole path segments and sort results so glob imports stay deterministic. */
function globSegments(prefix, segments) {
	const [head, ...rest] = segments;
	if (head === void 0) return [prefix];
	if (!/[*?]/.test(head)) return globSegments(join(prefix, head), rest);
	let names;
	try {
		names = readdirSync(prefix);
	} catch {
		return [];
	}
	const matcher = segmentMatcher(head);
	return names.filter((name) => matcher.test(name)).sort().flatMap((name) => globSegments(join(prefix, name), rest));
}
/** Resolve one Include pathname to the existing regular files it names. */
function resolveInclude(spec, baseDir) {
	const expanded = expandTilde(spec);
	const full = isAbsolute(expanded) ? expanded : join(baseDir, expanded);
	if (!/[*?]/.test(full)) return existsSync(full) ? [full] : [];
	const root = /^([A-Za-z]:[\\/]|[\\/])/.exec(full)?.[1] ?? "";
	const segments = full.slice(root.length).split(/[\\/]+/).filter((part) => part !== "");
	return globSegments(root === "" ? "." : root, segments).filter((path) => {
		try {
			return statSync(path).isFile();
		} catch {
			return false;
		}
	});
}
function readLines(file, baseDir, visited, depth) {
	if (depth > MAX_INCLUDE_DEPTH) return [];
	let key;
	try {
		key = realpathSync(file);
	} catch {
		return [];
	}
	if (visited.has(key)) return [];
	visited.add(key);
	let text;
	try {
		text = readFileSync(key, "utf8");
	} catch {
		return [];
	}
	const out = [];
	for (const raw of text.split(/\r?\n/)) {
		const match = LINE_RE.exec(raw.trim());
		if (match === null || match[1].toLowerCase() !== "include") {
			out.push(raw);
			continue;
		}
		for (const spec of match[2].trim().split(/\s+/).filter((part) => part !== "")) for (const included of resolveInclude(spec, baseDir)) out.push(...readLines(included, baseDir, visited, depth + 1));
	}
	return out;
}
function readSshConfigBlocks(configPath) {
	const blocks = [];
	const skipped = [];
	const lines = readLines(configPath, dirname(configPath), /* @__PURE__ */ new Set(), 0);
	let current;
	for (const raw of lines) {
		const match = LINE_RE.exec(raw.trim());
		if (match === null) continue;
		const key = match[1].toLowerCase();
		const value = match[2].trim();
		if (key === "host") {
			current = {
				pattern: value,
				props: {}
			};
			blocks.push(current);
			continue;
		}
		if (key === "match") {
			skipped.push({
				name: "Match " + value,
				reason: "match"
			});
			current = void 0;
			continue;
		}
		if (current !== void 0) current.props[key] = value;
	}
	return {
		blocks,
		skipped
	};
}
//#endregion
//#region src/store.ts
/** Atomically persist host entries in `$DSH_HOME/dsh-ssh.json` with every secret encrypted by the system-keychain vault. */
const FORMAT_VERSION = 2;
const MAX_PRIVATE_KEY_BYTES = 48 * 1024;
function storePath() {
	return join(dshHome(), "dsh-ssh.json");
}
function sshConfigPath() {
	return join(homedir(), ".ssh", "config");
}
function validateAuth(auth) {
	if (typeof auth !== "object" || auth === null) return "auth must be an object";
	const a = auth;
	if (a.kind !== "key" && a.kind !== "password" && a.kind !== "agent") return "auth.kind must be key, password or agent";
	if (a.kind === "key") {
		const hasPath = typeof a.keyPath === "string" && a.keyPath.trim() !== "";
		const hasPrivateKey = typeof a.privateKey === "string" && a.privateKey.trim() !== "";
		if (!hasPath && !hasPrivateKey) return "auth.keyPath or auth.privateKey is required for key auth";
		if (a.keyPath !== void 0 && typeof a.keyPath !== "string") return "auth.keyPath must be a string when provided";
		if (a.privateKey !== void 0 && (typeof a.privateKey !== "string" || privateKeyError(a.privateKey.trim()) !== void 0)) return "auth.privateKey must be a PEM or OpenSSH private key under 48 KiB";
		if (a.passphrase !== void 0 && typeof a.passphrase !== "string") return "auth.passphrase must be a string when provided";
	}
	if (a.kind === "password" && a.password !== void 0 && typeof a.password !== "string") return "auth.password must be a string when provided";
	if (a.kind === "agent" && a.agentPath !== void 0 && typeof a.agentPath !== "string") return "auth.agentPath must be a string when provided";
}
const UNSAFE_SHELL_PUNCT_RE = /[`$;|&<>()'"\\]/;
function hasUnsafeShellChar(value) {
	if (UNSAFE_SHELL_PUNCT_RE.test(value)) return true;
	for (let i = 0; i < value.length; i += 1) {
		const code = value.charCodeAt(i);
		if (code <= 32 || code === 127) return true;
	}
	return false;
}
function validateHostPayload(payload) {
	if (typeof payload !== "object" || payload === null) return "body must be a JSON object";
	const p = payload;
	if (typeof p.host !== "string" || p.host.trim() === "") return "host is required";
	if (typeof p.user !== "string" || p.user.trim() === "") return "user is required";
	if (hasUnsafeShellChar(p.host.trim())) return "host contains disallowed whitespace or shell characters";
	if (p.host.trim().startsWith("-")) return "host must not start with -";
	if (hasUnsafeShellChar(p.user.trim())) return "user contains disallowed whitespace or shell characters";
	if (p.auth !== void 0) {
		const authError = validateAuth(p.auth);
		if (authError !== void 0) return authError;
	}
	if (p.port !== void 0 && (typeof p.port !== "number" || !Number.isInteger(p.port) || p.port < 1 || p.port > 65535)) return "port must be an integer in 1..65535";
	if (p.proxyJump !== void 0 && (!Array.isArray(p.proxyJump) || p.proxyJump.some((x) => typeof x !== "string" || x === ""))) return "proxyJump must be an array of alias strings";
	if (p.proxyCommand !== void 0 && typeof p.proxyCommand !== "string") return "proxyCommand must be a string when provided";
	const proxyCommand = typeof p.proxyCommand === "string" ? normalizeProxyCommand(p.proxyCommand) : void 0;
	const proxyJump = Array.isArray(p.proxyJump) ? p.proxyJump : [];
	if (proxyCommand !== void 0 && proxyJump.length > 0) return "proxyCommand and proxyJump cannot be combined — pick one transport per host";
	if (p.tags !== void 0 && (!Array.isArray(p.tags) || p.tags.some((x) => typeof x !== "string"))) return "tags must be an array of strings";
	if (p.forwardAgent !== void 0 && typeof p.forwardAgent !== "boolean") return "forwardAgent must be a boolean";
}
function isRecordValue(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isStoredSecretValue(value) {
	return value === void 0 || typeof value === "string" || isSecretEnvelope(value);
}
function isStoredHostShape(value) {
	if (!isRecordValue(value)) return false;
	if (typeof value.alias !== "string" || value.alias === "") return false;
	if (typeof value.host !== "string" || value.host === "" || typeof value.user !== "string" || value.user === "") return false;
	if (value.port !== void 0 && (typeof value.port !== "number" || !Number.isInteger(value.port) || value.port < 1 || value.port > 65535)) return false;
	if (value.proxyJump !== void 0 && (!Array.isArray(value.proxyJump) || value.proxyJump.some((item) => typeof item !== "string" || item === ""))) return false;
	if (value.proxyCommand !== void 0 && typeof value.proxyCommand !== "string") return false;
	if (value.tags !== void 0 && (!Array.isArray(value.tags) || value.tags.some((item) => typeof item !== "string"))) return false;
	if (value.description !== void 0 && typeof value.description !== "string") return false;
	if (value.environment !== void 0 && typeof value.environment !== "string") return false;
	if (value.location !== void 0 && typeof value.location !== "string") return false;
	if (value.forwardAgent !== void 0 && typeof value.forwardAgent !== "boolean") return false;
	if (value.createdAt !== void 0 && (typeof value.createdAt !== "number" || !Number.isFinite(value.createdAt))) return false;
	if (value.updatedAt !== void 0 && (typeof value.updatedAt !== "number" || !Number.isFinite(value.updatedAt))) return false;
	if (!isRecordValue(value.auth)) return false;
	const auth = value.auth;
	if (auth.kind !== "key" && auth.kind !== "password" && auth.kind !== "agent") return false;
	if (!isStoredSecretValue(auth.password) || !isStoredSecretValue(auth.passphrase) || !isStoredSecretValue(auth.privateKey)) return false;
	for (const field of [
		"keyPath",
		"agentPath",
		"managedKeyId"
	]) if (auth[field] !== void 0 && typeof auth[field] !== "string") return false;
	return true;
}
function isStoredKeyShape(value) {
	if (!isRecordValue(value)) return false;
	if (typeof value.id !== "string" || value.id === "" || typeof value.name !== "string") return false;
	if (value.source !== void 0 && value.source !== "path" && value.source !== "inline") return false;
	if (value.path !== void 0 && typeof value.path !== "string") return false;
	if (value.note !== void 0 && typeof value.note !== "string") return false;
	if (!isStoredSecretValue(value.passphrase) || !isStoredSecretValue(value.privateKey)) return false;
	if (value.createdAt !== void 0 && typeof value.createdAt !== "number") return false;
	if (value.updatedAt !== void 0 && typeof value.updatedAt !== "number") return false;
	return true;
}
function buildValidatedHostEntry(payload, now) {
	const alias = payload.alias?.trim();
	if (!alias) throw new Error("alias is required");
	const aliasError = validateAlias(alias);
	if (aliasError !== void 0) throw new Error(aliasError);
	const bodyError = validateHostPayload(payload);
	if (bodyError !== void 0) throw new Error(bodyError);
	if (payload.auth === void 0) throw new Error("auth is required");
	return {
		alias,
		host: payload.host.trim(),
		port: payload.port ?? 22,
		user: payload.user.trim(),
		auth: {
			kind: payload.auth.kind,
			keyPath: payload.auth.kind === "key" ? expandHome(payload.auth.keyPath?.trim() ?? "") || void 0 : void 0,
			passphrase: payload.auth.kind === "key" ? payload.auth.passphrase || void 0 : void 0,
			password: payload.auth.kind === "password" ? payload.auth.password : void 0,
			privateKey: payload.auth.kind === "key" ? normalizePrivateKey(payload.auth.privateKey) : void 0,
			managedKeyId: payload.auth.kind === "key" ? payload.auth.managedKeyId : void 0,
			agentPath: payload.auth.kind === "agent" ? normalizeAgentPath(payload.auth.agentPath) : void 0
		},
		proxyJump: [...payload.proxyJump ?? []],
		proxyCommand: normalizeProxyCommand(payload.proxyCommand),
		description: payload.description?.trim() || void 0,
		environment: payload.environment?.trim() || void 0,
		tags: [...payload.tags ?? []].map((tag) => tag.trim()).filter((tag) => tag !== ""),
		location: payload.location?.trim() || void 0,
		forwardAgent: payload.forwardAgent === true ? true : void 0,
		createdAt: now,
		updatedAt: now
	};
}
/** Alias grammar accepts IP and domain-style identifiers. */
const ALIAS_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
function validateAlias(alias) {
	if (!ALIAS_RE.test(alias)) return "alias must be letters, digits, dots, hyphens or underscores";
}
var HostStore = class {
	path;
	sshConfigOverride;
	vault;
	constructor(path, sshConfigOverride, vault = new KeyringSecretVault()) {
		this.path = resolve(path ?? storePath());
		this.sshConfigOverride = sshConfigOverride;
		this.vault = vault;
	}
	list(query) {
		const file = this.load();
		const needle = query?.trim().toLowerCase();
		if (needle === void 0 || needle === "") return [...file.hosts];
		return file.hosts.filter((entry) => entry.alias.toLowerCase().includes(needle) || (entry.description ?? "").toLowerCase().includes(needle) || entry.host.toLowerCase().includes(needle) || entry.tags.some((tag) => tag.toLowerCase().includes(needle)));
	}
	/** Secret-free host list that never opens the keychain, decrypts, or migrates the store. */
	listSummaries(query) {
		return this.storedHosts(query).map((entry) => this.summarize(entry));
	}
	/** Browser-only host list with the same keychain-free guarantee as listSummaries. */
	listPanelSummaries(query) {
		return this.storedHosts(query).map((entry) => this.summarizePanel(entry));
	}
	/** Presence check that never decrypts, so plugin activation does not depend on keychain availability. */
	hasStoredHosts() {
		try {
			const parsed = JSON.parse(readFileSync(this.path, "utf8"));
			return Array.isArray(parsed.hosts) && parsed.hosts.length > 0;
		} catch {
			return false;
		}
	}
	find(alias) {
		return this.load().hosts.find((entry) => entry.alias === alias);
	}
	/** Secret-free host lookup that never opens the keychain, decrypts, or migrates the store. */
	findSummary(alias) {
		const entry = this.readStored()?.hosts.find((candidate) => candidate.alias === alias);
		return entry === void 0 ? void 0 : this.summarize(entry);
	}
	/** Secret-free projection for browser and agent surfaces. */
	summarize(entry) {
		let keyReady = true;
		if (entry.auth.kind === "key") keyReady = entry.auth.privateKey !== void 0 || entry.auth.keyPath !== void 0 && entry.auth.keyPath !== "" && existsSync(expandHome(entry.auth.keyPath));
		else if (entry.auth.kind === "agent") keyReady = false;
		return {
			alias: entry.alias,
			host: entry.host,
			port: entry.port,
			user: entry.user,
			auth: entry.auth.kind,
			keyReady,
			proxyJump: [...entry.proxyJump],
			...entry.proxyCommand !== void 0 ? { proxyCommand: entry.proxyCommand } : {},
			...entry.description !== void 0 ? { description: entry.description } : {},
			...entry.environment !== void 0 ? { environment: entry.environment } : {},
			tags: [...entry.tags],
			...entry.location !== void 0 ? { location: entry.location } : {},
			forwardAgent: entry.forwardAgent === true,
			createdAt: entry.createdAt,
			updatedAt: entry.updatedAt
		};
	}
	/** Browser-only projection exposing the stored key path for managed-key matching. */
	summarizePanel(entry) {
		return {
			...this.summarize(entry),
			...entry.auth.kind === "key" && entry.auth.keyPath !== void 0 && entry.auth.keyPath !== "" ? { keyPath: entry.auth.keyPath } : {},
			...entry.auth.kind === "key" && entry.auth.managedKeyId !== void 0 ? { managedKeyId: entry.auth.managedKeyId } : {}
		};
	}
	create(payload) {
		const entry = buildValidatedHostEntry(payload, Date.now());
		const file = this.load();
		if (file.hosts.some((existing) => existing.alias === entry.alias)) throw new Error(`alias '${entry.alias}' already exists`);
		const nextFile = {
			version: file.version,
			hosts: [...file.hosts, entry],
			...file.keys !== void 0 ? { keys: file.keys } : {}
		};
		this.save(nextFile);
		return entry;
	}
	update(alias, patch) {
		const file = this.load();
		const index = file.hosts.findIndex((candidate) => candidate.alias === alias);
		if (index < 0) throw new Error(`alias '${alias}' not found`);
		const entry = file.hosts[index];
		if (patch.host !== void 0 && (typeof patch.host !== "string" || patch.host.trim() === "")) throw new Error("host is required");
		if (typeof patch.host === "string" && patch.host.trim().startsWith("-")) throw new Error("host must not start with -");
		if (patch.user !== void 0 && (typeof patch.user !== "string" || patch.user.trim() === "")) throw new Error("user is required");
		if (patch.port !== void 0 && (typeof patch.port !== "number" || !Number.isInteger(patch.port) || patch.port < 1 || patch.port > 65535)) throw new Error("port must be an integer in 1..65535");
		if (patch.proxyJump !== void 0 && (!Array.isArray(patch.proxyJump) || patch.proxyJump.some((x) => typeof x !== "string" || x === ""))) throw new Error("proxyJump must be an array of alias strings");
		if (patch.proxyCommand !== void 0 && typeof patch.proxyCommand !== "string") throw new Error("proxyCommand must be a string when provided");
		if (patch.forwardAgent !== void 0 && typeof patch.forwardAgent !== "boolean") throw new Error("forwardAgent must be a boolean");
		const mergedProxyCommand = patch.proxyCommand !== void 0 ? normalizeProxyCommand(patch.proxyCommand) : entry.proxyCommand;
		if (mergedProxyCommand !== void 0 && (patch.proxyJump ?? entry.proxyJump).length > 0) throw new Error("proxyCommand and proxyJump cannot be combined — pick one transport per host");
		if (patch.tags !== void 0 && (!Array.isArray(patch.tags) || patch.tags.some((x) => typeof x !== "string"))) throw new Error("tags must be an array of strings");
		if (patch.description !== void 0 && typeof patch.description !== "string") throw new Error("description must be a string when provided");
		if (patch.environment !== void 0 && typeof patch.environment !== "string") throw new Error("environment must be a string when provided");
		if (patch.location !== void 0 && typeof patch.location !== "string") throw new Error("location must be a string when provided");
		if (patch.auth !== void 0) {
			const authError = validateAuth(patch.auth);
			if (authError !== void 0) throw new Error(authError);
		}
		let nextAuth = entry.auth;
		if (patch.auth !== void 0) {
			const auth = patch.auth;
			const nextKeyPath = auth.kind === "key" ? expandHome(auth.keyPath?.trim() ?? "") || void 0 : void 0;
			const nextPrivateKey = auth.kind === "key" ? normalizePrivateKey(auth.privateKey) : void 0;
			const keyChanged = auth.kind === "key" && (nextKeyPath !== entry.auth.keyPath || nextPrivateKey !== entry.auth.privateKey);
			nextAuth = {
				kind: auth.kind,
				keyPath: nextKeyPath,
				passphrase: auth.kind === "key" ? auth.passphrase !== void 0 ? auth.passphrase || void 0 : keyChanged ? void 0 : entry.auth.passphrase : void 0,
				password: auth.kind === "password" ? auth.password : void 0,
				privateKey: nextPrivateKey,
				managedKeyId: auth.kind === "key" ? auth.managedKeyId : void 0,
				agentPath: auth.kind === "agent" ? auth.agentPath !== void 0 ? normalizeAgentPath(auth.agentPath) : entry.auth.agentPath : void 0
			};
		}
		const nextEntry = {
			...entry,
			host: patch.host !== void 0 ? patch.host.trim() : entry.host,
			port: patch.port !== void 0 ? patch.port : entry.port,
			user: patch.user !== void 0 ? patch.user.trim() : entry.user,
			auth: nextAuth,
			proxyJump: patch.proxyJump !== void 0 ? [...patch.proxyJump] : entry.proxyJump,
			proxyCommand: patch.proxyCommand !== void 0 ? mergedProxyCommand : entry.proxyCommand,
			description: patch.description !== void 0 ? patch.description.trim() || void 0 : entry.description,
			environment: patch.environment !== void 0 ? patch.environment.trim() || void 0 : entry.environment,
			tags: patch.tags !== void 0 ? [...patch.tags].map((tag) => tag.trim()).filter((tag) => tag !== "") : entry.tags,
			location: patch.location !== void 0 ? patch.location.trim() || void 0 : entry.location,
			forwardAgent: patch.forwardAgent !== void 0 ? patch.forwardAgent === true ? true : void 0 : entry.forwardAgent,
			updatedAt: Date.now()
		};
		const nextFile = {
			version: file.version,
			hosts: file.hosts.map((candidate, candidateIndex) => candidateIndex === index ? nextEntry : candidate),
			...file.keys !== void 0 ? { keys: file.keys } : {}
		};
		this.save(nextFile);
		return nextEntry;
	}
	delete(alias) {
		const file = this.load();
		const index = file.hosts.findIndex((candidate) => candidate.alias === alias);
		if (index < 0) throw new Error(`alias '${alias}' not found`);
		const nextFile = {
			version: file.version,
			hosts: file.hosts.filter((_, candidateIndex) => candidateIndex !== index),
			...file.keys !== void 0 ? { keys: file.keys } : {}
		};
		this.save(nextFile);
	}
	listKeys() {
		const file = this.readStored();
		if (file === void 0) return [];
		return (file.keys ?? []).map((key) => this.summarizeKey(key, file));
	}
	/** Register a local key path or an imported private-key body. */
	createKey(payload) {
		const name = requiredKeyName(payload.name);
		const source = payload.source ?? "path";
		if (source !== "path" && source !== "inline") throw new Error("key source must be path or inline");
		const file = this.load();
		const now = Date.now();
		const entry = {
			id: randomUUID(),
			name,
			source,
			...source === "path" ? { path: requiredKeyPath(payload.path) } : { privateKey: requiredPrivateKey(payload.privateKey) },
			passphrase: typeof payload.passphrase === "string" && payload.passphrase !== "" ? payload.passphrase : void 0,
			note: typeof payload.note === "string" ? payload.note.trim() || void 0 : void 0,
			createdAt: now,
			updatedAt: now
		};
		const nextFile = {
			version: file.version,
			hosts: file.hosts,
			keys: [...file.keys ?? [], entry]
		};
		this.save(nextFile);
		return this.summarizeKey(entry, nextFile);
	}
	/** Omitted fields and a blank passphrase preserve stored values. */
	updateKey(id, patch) {
		const file = this.load();
		const keys = file.keys ?? [];
		const index = keys.findIndex((candidate) => candidate.id === id);
		if (index < 0) throw new Error(`managed key '${id}' not found`);
		const entry = keys[index];
		const nextName = patch.name !== void 0 ? requiredKeyName(patch.name) : entry.name;
		const nextSource = patch.source ?? entry.source;
		if (nextSource !== "path" && nextSource !== "inline") throw new Error("key source must be path or inline");
		const nextPath = nextSource === "path" ? patch.path !== void 0 ? requiredKeyPath(patch.path) : entry.source === "path" ? entry.path : requiredKeyPath(void 0) : void 0;
		const nextPrivateKey = nextSource === "inline" ? patch.privateKey !== void 0 ? requiredPrivateKey(patch.privateKey) : entry.source === "inline" ? entry.privateKey : requiredPrivateKey(void 0) : void 0;
		const nextPassphrase = patch.passphrase !== void 0 ? patch.passphrase === null || patch.passphrase === "" ? void 0 : patch.passphrase : entry.passphrase;
		const nextNote = patch.note !== void 0 ? typeof patch.note === "string" ? patch.note.trim() || void 0 : void 0 : entry.note;
		const nextEntry = {
			...entry,
			name: nextName,
			source: nextSource,
			path: nextPath,
			privateKey: nextPrivateKey,
			passphrase: nextPassphrase,
			note: nextNote,
			updatedAt: Date.now()
		};
		const nextFile = {
			version: file.version,
			hosts: file.hosts,
			keys: keys.map((candidate, candidateIndex) => candidateIndex === index ? nextEntry : candidate)
		};
		this.save(nextFile);
		return this.summarizeKey(nextEntry, nextFile);
	}
	/** Delete only the managed reference; host auth.keyPath values remain untouched. */
	deleteKey(id) {
		const file = this.load();
		const keys = file.keys ?? [];
		const index = keys.findIndex((candidate) => candidate.id === id);
		if (index < 0) throw new Error(`managed key '${id}' not found`);
		const nextFile = {
			version: file.version,
			hosts: file.hosts,
			keys: keys.filter((_, candidateIndex) => candidateIndex !== index)
		};
		this.save(nextFile);
	}
	/** Return all decrypted managed keys (for backup export only). */
	listKeysWithSecrets() {
		return [...this.load().keys ?? []];
	}
	/** Write a timestamped mode-0600 backup copy before destructive imports. */
	createLocalBackup() {
		if (!existsSync(this.path)) return void 0;
		const stamp = (/* @__PURE__ */ new Date()).toISOString().replaceAll(/[:.]/g, "-");
		const target = `${this.path}.bak-${stamp}`;
		writeFileSync(target, readFileSync(this.path), { mode: 384 });
		return target;
	}
	/** Resolve a transient managed-key selection into the host's runtime key material. */
	resolveManagedKey(payload) {
		if (payload.managedKeyId === void 0) return payload;
		if (typeof payload.managedKeyId !== "string" || payload.managedKeyId === "") throw new Error("managedKeyId must be a non-empty string");
		if (payload.auth !== void 0 && payload.auth.kind !== "key") throw new Error("managedKeyId requires key auth");
		const key = this.load().keys?.find((candidate) => candidate.id === payload.managedKeyId);
		if (key === void 0) throw new Error(`managed key '${payload.managedKeyId}' not found`);
		const { managedKeyId: _managedKeyId, ...rest } = payload;
		return {
			...rest,
			auth: {
				...payload.auth,
				kind: "key",
				keyPath: key.source === "path" ? key.path : void 0,
				privateKey: key.source === "inline" ? key.privateKey : void 0,
				managedKeyId: key.id,
				passphrase: key.passphrase ?? ""
			}
		};
	}
	summarizeKey(key, file) {
		const resolvedPath = key.path === void 0 ? void 0 : expandHome(key.path);
		const source = key.source ?? "path";
		const usedBy = file.hosts.filter((host) => host.auth.kind === "key" && (host.auth.managedKeyId === key.id || resolvedPath !== void 0 && host.auth.keyPath !== void 0 && host.auth.keyPath !== "" && expandHome(host.auth.keyPath) === resolvedPath)).map((host) => host.alias);
		return {
			id: key.id,
			name: key.name,
			source,
			...key.path !== void 0 ? { path: key.path } : {},
			hasPrivateKey: source === "inline" && key.privateKey !== void 0,
			hasPassphrase: key.passphrase !== void 0 && key.passphrase !== "",
			note: key.note,
			exists: source === "inline" ? key.privateKey !== void 0 : resolvedPath !== void 0 && existsSync(resolvedPath),
			usedBy,
			createdAt: key.createdAt,
			updatedAt: key.updatedAt
		};
	}
	/**
	* Import single-pattern Host blocks, expanding Include and preserving
	* ProxyCommand. Skip Match, wildcard, invalid, and existing aliases with a
	* reason; a missing HostName falls back to the pattern.
	*/
	importFromSshConfig() {
		const configPath = this.sshConfigOverride ?? sshConfigPath();
		if (!existsSync(configPath)) return {
			parsed: 0,
			added: 0,
			skipped: 0,
			skippedBlocks: []
		};
		const { blocks, skipped } = readSshConfigBlocks(configPath);
		const skippedBlocks = [...skipped];
		const skippedNames = new Set(skipped.map((block) => block.name));
		const skip = (name, reason) => {
			if (name === "" || skippedNames.has(name)) return;
			skippedNames.add(name);
			skippedBlocks.push({
				name,
				reason
			});
		};
		const file = this.load();
		const existingAliases = new Set(file.hosts.map((entry) => entry.alias));
		const addedEntries = [];
		const now = Date.now();
		for (const block of blocks) {
			const pattern = block.pattern.split(/\s+/)[0];
			if (pattern.includes("*") || pattern.includes("?")) {
				skip(pattern, "wildcard");
				continue;
			}
			if (existingAliases.has(pattern)) {
				skip(pattern, "existing");
				continue;
			}
			const payload = {
				alias: pattern,
				host: block.props.hostname !== void 0 && block.props.hostname !== "" ? block.props.hostname : pattern,
				port: block.props.port !== void 0 ? Number.parseInt(block.props.port, 10) : 22,
				user: block.props.user ?? process.env.USER ?? "root",
				auth: {
					kind: block.props.identityfile !== void 0 ? "key" : block.props.identityagent !== void 0 && block.props.identityagent.toLowerCase() !== "none" ? "agent" : "password",
					keyPath: block.props.identityfile,
					password: block.props.password,
					agentPath: block.props.identityagent !== void 0 && block.props.identityagent.toLowerCase() !== "none" ? normalizeAgentPath(block.props.identityagent) : void 0
				},
				proxyJump: block.props.proxyjump !== void 0 ? block.props.proxyjump.split(",").map((hop) => hop.trim()).filter((hop) => hop !== "") : [],
				proxyCommand: block.props.proxycommand,
				description: block.props.description,
				environment: block.props.environment,
				tags: (block.props.tags ?? "").split(",").map((tag) => tag.trim()).filter((tag) => tag !== ""),
				location: block.props.location,
				forwardAgent: parseForwardAgentValue(block.props.forwardagent)
			};
			try {
				const entry = buildValidatedHostEntry(payload, now);
				existingAliases.add(entry.alias);
				addedEntries.push(entry);
			} catch {
				skip(pattern, "invalid");
			}
		}
		if (addedEntries.length > 0) {
			const nextFile = {
				version: file.version,
				hosts: [...file.hosts, ...addedEntries],
				...file.keys !== void 0 ? { keys: file.keys } : {}
			};
			this.save(nextFile);
		}
		return {
			parsed: blocks.length,
			added: addedEntries.length,
			skipped: skippedBlocks.length,
			skippedBlocks
		};
	}
	/** Cache parsed store data by file identity; every save invalidates it. */
	cache;
	load() {
		let stats;
		try {
			stats = statSync(this.path);
		} catch {
			this.cache = void 0;
			return {
				version: FORMAT_VERSION,
				hosts: []
			};
		}
		if (this.cache !== void 0 && this.cache.mtimeMs === stats.mtimeMs && this.cache.size === stats.size && this.cache.ino === stats.ino) return this.cache.file;
		const parsed = this.readStored();
		if (parsed === void 0) return {
			version: FORMAT_VERSION,
			hosts: []
		};
		const hydrated = this.hydrate(parsed);
		if (hydrated.legacy) {
			this.writeStored(this.dehydrate(hydrated.file));
			this.cache = void 0;
			return hydrated.file;
		}
		this.cache = {
			mtimeMs: stats.mtimeMs,
			size: stats.size,
			ino: stats.ino,
			file: hydrated.file
		};
		return hydrated.file;
	}
	readStored() {
		try {
			const parsed = JSON.parse(readFileSync(this.path, "utf8"));
			if (typeof parsed !== "object" || parsed === null || !Array.isArray(parsed.hosts) || !parsed.hosts.every(isStoredHostShape) || parsed.keys !== void 0 && (!Array.isArray(parsed.keys) || !parsed.keys.every(isStoredKeyShape))) throw new Error("store file shape invalid");
			return {
				...parsed,
				hosts: parsed.hosts.map((host) => ({
					...host,
					port: host.port ?? 22,
					proxyJump: Array.isArray(host.proxyJump) ? host.proxyJump : [],
					tags: Array.isArray(host.tags) ? host.tags : []
				}))
			};
		} catch {
			this.cache = void 0;
			try {
				renameSync(this.path, `${this.path}.corrupt-${Date.now()}`);
			} catch {}
			return;
		}
	}
	storedHosts(query) {
		const hosts = this.readStored()?.hosts ?? [];
		const needle = query?.trim().toLowerCase();
		if (needle === void 0 || needle === "") return [...hosts];
		return hosts.filter((entry) => entry.alias.toLowerCase().includes(needle) || (entry.description ?? "").toLowerCase().includes(needle) || entry.host.toLowerCase().includes(needle) || entry.tags.some((tag) => tag.toLowerCase().includes(needle)));
	}
	save(file) {
		this.writeStored(this.dehydrate(file));
	}
	hydrate(stored) {
		const state = { legacy: false };
		const hosts = stored.hosts.map((host) => ({
			...host,
			auth: {
				...host.auth,
				password: this.readSecret(host.auth.password, `host:${host.alias}:password`, state),
				passphrase: this.readSecret(host.auth.passphrase, `host:${host.alias}:passphrase`, state),
				privateKey: this.readSecret(host.auth.privateKey, `host:${host.alias}:private-key`, state)
			}
		}));
		const keys = stored.keys?.map((key) => ({
			...key,
			source: key.source ?? "path",
			passphrase: this.readSecret(key.passphrase, `key:${key.id}:passphrase`, state),
			privateKey: this.readSecret(key.privateKey, `key:${key.id}:private-key`, state)
		}));
		return {
			file: {
				version: FORMAT_VERSION,
				hosts,
				...keys !== void 0 ? { keys } : {}
			},
			legacy: state.legacy
		};
	}
	dehydrate(file) {
		return {
			version: FORMAT_VERSION,
			hosts: file.hosts.map((host) => ({
				...host,
				auth: {
					...host.auth,
					password: this.writeSecret(host.auth.password, `host:${host.alias}:password`),
					passphrase: this.writeSecret(host.auth.passphrase, `host:${host.alias}:passphrase`),
					privateKey: this.writeSecret(host.auth.privateKey, `host:${host.alias}:private-key`)
				}
			})),
			...file.keys !== void 0 ? { keys: file.keys.map((key) => ({
				...key,
				passphrase: this.writeSecret(key.passphrase, `key:${key.id}:passphrase`),
				privateKey: this.writeSecret(key.privateKey, `key:${key.id}:private-key`)
			})) } : {}
		};
	}
	readSecret(value, context, state) {
		if (value === void 0) return void 0;
		if (typeof value === "string") {
			state.legacy = true;
			return value;
		}
		if (!isSecretEnvelope(value)) throw new Error("stored SSH secret envelope is invalid");
		return this.vault.decrypt(value, context);
	}
	writeSecret(value, context) {
		return value === void 0 ? void 0 : this.vault.encrypt(value, context);
	}
	writeStored(file) {
		const dir = dirname(this.path);
		if (!existsSync(dir)) mkdirSync(dir, {
			recursive: true,
			mode: 448
		});
		const tmp = `${this.path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
		try {
			writeFileSync(tmp, JSON.stringify(file, null, 2) + "\n", {
				encoding: "utf8",
				mode: 384
			});
			renameSync(tmp, this.path);
		} catch (error) {
			try {
				unlinkSync(tmp);
			} catch {}
			throw error;
		}
		this.cache = void 0;
	}
};
/** Trim an agent path, expand `~`, and resolve the SSH_AUTH_SOCK token. */
function normalizeAgentPath(agentPath) {
	const trimmed = agentPath?.trim();
	if (trimmed === void 0 || trimmed === "") return void 0;
	if (trimmed === "SSH_AUTH_SOCK" || trimmed === "$SSH_AUTH_SOCK") {
		const sock = process.env.SSH_AUTH_SOCK;
		return sock !== void 0 && sock !== "" ? sock : void 0;
	}
	return expandHome(trimmed);
}
/** Trim ProxyCommand and treat empty or OpenSSH `none` as an explicit clear. */
function normalizeProxyCommand(raw) {
	const trimmed = raw?.trim();
	if (trimmed === void 0 || trimmed === "") return void 0;
	if (trimmed.toLowerCase() === "none") return void 0;
	return trimmed;
}
/**
* Enable forwarding only for explicit yes/true/on. Unknown values leave it
* off without discarding the Host block.
*/
function parseForwardAgentValue(raw) {
	const value = raw?.trim().toLowerCase();
	return value === "yes" || value === "true" || value === "on";
}
function requiredKeyName(value) {
	if (typeof value !== "string" || value.trim() === "") throw new Error("key name is required");
	return value.trim();
}
function requiredKeyPath(value) {
	if (typeof value !== "string" || value.trim() === "") throw new Error("key path is required");
	const path = expandHome(value.trim());
	if (!isAbsolute(path)) throw new Error("key path must be absolute");
	return path;
}
function privateKeyError(value) {
	if (Buffer.byteLength(value, "utf8") > MAX_PRIVATE_KEY_BYTES) return "private key is too large";
	if (!/^-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/.test(value)) return "private key must be PEM or OpenSSH encoded";
}
function normalizePrivateKey(value) {
	const trimmed = value?.trim();
	if (trimmed === void 0 || trimmed === "") return void 0;
	const error = privateKeyError(trimmed);
	if (error !== void 0) throw new Error(error);
	return trimmed;
}
function requiredPrivateKey(value) {
	const key = normalizePrivateKey(typeof value === "string" ? value : void 0);
	if (key === void 0) throw new Error("private key is required");
	return key;
}
function expandHome(path) {
	let clean = path.trim();
	if (clean.startsWith("\"") && clean.endsWith("\"") || clean.startsWith("'") && clean.endsWith("'")) {
		if (clean.length >= 2) clean = clean.slice(1, -1).trim();
	}
	if (clean === "~") return homedir();
	if (clean.startsWith("~/") || clean.startsWith("~\\")) return join(homedir(), clean.slice(2));
	return clean;
}
//#endregion
//#region src/engine/proxy-command.ts
/**
* Run the user's ProxyCommand with Host privileges and expose its stdio as the
* ssh2 transport, matching ssh(1)'s trust for the same configuration line.
* Gated behind explicit `allowProxyCommand: true` (default false).
*/
const KILL_GRACE_MS = 2e3;
/** Expand ProxyCommand tokens; unknown `%X` sequences remain verbatim. */
function expandProxyTokens(command, target) {
	return command.replace(/%[hprn%]/g, (token) => {
		switch (token) {
			case "%h": return target.host;
			case "%p": return String(target.port);
			case "%r": return target.user;
			case "%n": return target.alias;
			default: return "%";
		}
	});
}
/** Use the user's shell with `-c` on POSIX and cmd.exe with verbatim arguments on Windows. */
function spawnSpec(command) {
	if (process.platform === "win32") return {
		file: process.env.ComSpec ?? "cmd.exe",
		args: [
			"/d",
			"/s",
			"/c",
			"\"" + command + "\""
		],
		windowsVerbatimArguments: true
	};
	return {
		file: process.env.SHELL ?? "/bin/sh",
		args: ["-c", command]
	};
}
/**
* Bridge the command's stdio into a Duplex. Destroy it with exit status and
* stderr tail on spawn failure or pre-handshake exit instead of waiting for
* ssh2's ready timeout.
*/
function startProxyCommand(rawCommand, target, options = {}) {
	if (options.allowProxyCommand !== true) throw new Error("ProxyCommand execution is disabled by security policy (allowProxyCommand is false)");
	const spec = spawnSpec(expandProxyTokens(rawCommand, target));
	const child = spawn(spec.file, spec.args, {
		stdio: [
			"pipe",
			"pipe",
			"pipe"
		],
		windowsHide: true,
		...spec.windowsVerbatimArguments === true ? { windowsVerbatimArguments: true } : {},
		...process.platform === "win32" ? {} : { detached: true }
	});
	let stderr = "";
	child.stderr?.on("data", (chunk) => {
		stderr = (stderr + chunk.toString("utf8")).slice(-4096);
	});
	let killed = false;
	let exited = false;
	let escalateTimer;
	const clearEscalate = () => {
		if (escalateTimer === void 0) return;
		clearTimeout(escalateTimer);
		escalateTimer = void 0;
	};
	const kill = () => {
		if (killed || exited || child.exitCode !== null || child.signalCode !== null) return;
		killed = true;
		const pid = child.pid;
		const group = process.platform !== "win32" && pid !== void 0;
		try {
			if (group) process.kill(-pid, "SIGTERM");
			else child.kill();
		} catch {}
		escalateTimer = setTimeout(() => {
			escalateTimer = void 0;
			if (exited || child.exitCode !== null || child.signalCode !== null) return;
			try {
				if (group) process.kill(-pid, "SIGKILL");
				else child.kill("SIGKILL");
			} catch {}
		}, KILL_GRACE_MS);
		escalateTimer.unref();
	};
	function formatExitError(code, signal, stderrDetail) {
		const status = signal !== null ? "signal " + signal : "code " + String(code ?? "unknown");
		const detail = stderrDetail.trim();
		return /* @__PURE__ */ new Error("ProxyCommand exited (" + status + ")" + (detail === "" ? "" : ": " + detail));
	}
	const stream = new Duplex({
		read() {
			child.stdout?.resume();
		},
		write(chunk, _encoding, callback) {
			const stdin = child.stdin;
			if (stream.destroyed || stdin === null || stdin.destroyed) {
				callback(/* @__PURE__ */ new Error("ProxyCommand stdin is already closed"));
				return;
			}
			stdin.write(chunk, (err) => {
				if (!err) {
					callback();
					return;
				}
				if (child.exitCode !== null && child.exitCode !== 0 || child.signalCode !== null) {
					const exitErr = formatExitError(child.exitCode, child.signalCode, stderr);
					fail(exitErr);
					callback(exitErr);
					return;
				}
				let resolved = false;
				const onExit = (code, signal) => {
					if (resolved) return;
					resolved = true;
					clearTimeout(timer);
					const exitErr = code !== null && code !== 0 || signal !== null ? formatExitError(code, signal, stderr) : /* @__PURE__ */ new Error("ProxyCommand transport write failed: " + err.message);
					fail(exitErr);
					callback(exitErr);
				};
				const timer = setTimeout(() => {
					if (resolved) return;
					resolved = true;
					child.removeListener("exit", onExit);
					const transportErr = /* @__PURE__ */ new Error("ProxyCommand transport write failed: " + err.message);
					fail(transportErr);
					callback(transportErr);
				}, 200);
				timer.unref();
				child.once("exit", onExit);
			});
		},
		final(callback) {
			const stdin = child.stdin;
			if (stdin === null || stdin.destroyed) {
				callback();
				return;
			}
			stdin.end((err) => {
				if (err) callback(/* @__PURE__ */ new Error("ProxyCommand transport close failed: " + err.message));
				else callback();
			});
		},
		destroy(error, callback) {
			kill();
			callback(error);
		}
	});
	stream.on("error", () => {});
	let failed = false;
	const fail = (error) => {
		if (failed || stream.destroyed) return;
		failed = true;
		stream.destroy(error);
	};
	let stdoutEnded = false;
	const finishIfClean = () => {
		if (exited && stdoutEnded && !failed && !stream.destroyed) stream.push(null);
	};
	child.stdout?.on("data", (chunk) => {
		if (stream.push(chunk) === false) child.stdout?.pause();
	});
	child.stdout?.on("end", () => {
		stdoutEnded = true;
		finishIfClean();
	});
	child.stdout?.on("error", (error) => {
		fail(/* @__PURE__ */ new Error("ProxyCommand stdout error: " + error.message));
	});
	let stdinErrorPending = false;
	child.stdin?.on("error", (error) => {
		if (child.exitCode !== null && child.exitCode !== 0 || child.signalCode !== null) {
			fail(formatExitError(child.exitCode, child.signalCode, stderr));
			return;
		}
		if (exited || child.exitCode !== null || stdinErrorPending || failed || stream.destroyed) return;
		stdinErrorPending = true;
		const onExit = (code, signal) => {
			stdinErrorPending = false;
			clearTimeout(timer);
			if (code !== null && code !== 0 || signal !== null) fail(formatExitError(code, signal, stderr));
		};
		const timer = setTimeout(() => {
			stdinErrorPending = false;
			child.removeListener("exit", onExit);
			fail(/* @__PURE__ */ new Error("ProxyCommand transport error: " + error.message));
		}, 200);
		timer.unref();
		child.once("exit", onExit);
	});
	child.on("error", (error) => {
		clearEscalate();
		fail(/* @__PURE__ */ new Error("ProxyCommand could not start: " + error.message));
	});
	child.on("exit", (code, signal) => {
		exited = true;
		clearEscalate();
		if (code !== null && code !== 0 || signal !== null) {
			fail(formatExitError(code, signal, stderr));
			return;
		}
		finishIfClean();
	});
	return {
		stream,
		child
	};
}
//#endregion
//#region src/engine/connection-pool.ts
/** Default pre-ready ceiling; PAM/LDAP authentication can exceed shorter limits. */
const DEFAULT_CONNECT_TIMEOUT_MS = 3e4;
const DEFAULTS = {
	idleTimeoutMs: 30 * 6e4,
	connectTimeoutMs: DEFAULT_CONNECT_TIMEOUT_MS,
	keepaliveIntervalMs: 15e3,
	maxOutputBytes: 2 * 1024 * 1024,
	defaultExecTimeoutMs: 6e4,
	defaultMaxWorkers: 8,
	sftpConcurrency: 64,
	allowProxyCommand: false,
	hostKeyPolicy: "tofu"
};
function buildConnectConfig(entry, sock, opts, knownHosts, onHostKeyRejected) {
	const config = {
		host: entry.host,
		port: entry.port,
		username: entry.user,
		readyTimeout: opts.connectTimeoutMs,
		keepaliveInterval: opts.keepaliveIntervalMs,
		keepaliveCountMax: 3,
		tryKeyboard: true
	};
	if (knownHosts !== void 0) config.hostVerifier = (key) => {
		const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(key, "binary");
		const result = knownHosts.verify(entry.host, entry.port, keyBuf, opts.hostKeyPolicy);
		if (!result.ok) {
			onHostKeyRejected?.(result);
			return false;
		}
		return true;
	};
	if (sock !== void 0) config.sock = sock;
	if (entry.auth.kind === "password") config.password = entry.auth.password;
	else if (entry.auth.kind === "agent") {
		const agentPath = resolveAgentPath(entry.auth.agentPath);
		if (agentPath === void 0) throw new Error("ssh-agent is not available: set SSH_AUTH_SOCK or configure an agent path (use 'pageant' for PuTTY Pageant on Windows)");
		config.agent = agentPath;
	} else {
		if (entry.auth.privateKey !== void 0) config.privateKey = entry.auth.privateKey;
		else {
			const keyPath = entry.auth.keyPath === void 0 ? void 0 : expandHome(entry.auth.keyPath);
			if (keyPath === void 0 || !existsSync(keyPath)) throw new Error("private key not found: " + (entry.auth.keyPath ?? "(unset)"));
			config.privateKey = readFileSync(keyPath, "utf8");
		}
		if (entry.auth.passphrase !== void 0 && entry.auth.passphrase !== "") config.passphrase = entry.auth.passphrase;
	}
	if (entry.forwardAgent === true) {
		const agentPath = typeof config.agent === "string" ? config.agent : resolveForwardAgentPath(entry.auth.agentPath);
		if (agentPath === void 0) throw new Error("agent forwarding is enabled for this host but no ssh-agent endpoint is available: set SSH_AUTH_SOCK, start Pageant on Windows, or configure an agent path");
		config.agent = agentPath;
		config.agentForward = true;
	}
	return config;
}
/** Native Windows OpenSSH agent pipe; ssh2 accepts it as a real endpoint, while `pageant` remains explicit. */
const WINDOWS_AGENT_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";
function resolveAgentPath(agentPath) {
	const explicit = normalizeAgentPath(agentPath);
	if (explicit !== void 0) return explicit;
	const sock = process.env.SSH_AUTH_SOCK;
	if (sock !== void 0 && sock !== "") return sock;
	if (process.platform === "win32") return WINDOWS_AGENT_PIPE;
}
/**
* Resolve forwarding through the configured path, SSH_AUTH_SOCK, then the
* Windows OpenSSH pipe. Sharing authentication resolution keeps signing and
* auth on one agent.
*/
function resolveForwardAgentPath(agentPath) {
	return resolveAgentPath(agentPath);
}
/** Name the stalled phase because ssh2 reports one generic pre-ready timeout. */
function readyTimeoutMessage(timeoutMs, handshakeComplete) {
	const budget = typeof timeoutMs === "number" && timeoutMs > 0 ? " after " + timeoutMs + " ms" : "";
	return handshakeComplete ? "SSH authentication timed out" + budget + ": TCP connect and key exchange completed, but the server did not finish authenticating the user - raise the dsh-ssh connectTimeoutMs setting if this host is slow" : "SSH connection timed out" + budget + " before key exchange completed: TCP connect or the SSH key exchange did not finish - raise the dsh-ssh connectTimeoutMs setting if this host is slow";
}
/** Match ssh2's stable timeout level rather than its reused message text. */
function isReadyTimeout(error) {
	return error.level === "client-timeout";
}
function connectClient(config, onKeyboardInteractive, authKind, getHostKeyError) {
	return new Promise((resolve, reject) => {
		const client = new Client();
		let settled = false;
		let handshakeComplete = false;
		let passwordPromptResponded = false;
		const fail = (error) => {
			if (settled) return;
			settled = true;
			const sock = config.sock;
			if (sock !== void 0 && typeof sock.destroy === "function") try {
				sock.destroy();
			} catch {}
			try {
				client.destroy();
			} catch {}
			const hostKeyError = getHostKeyError?.();
			if (hostKeyError !== void 0) {
				reject(new Error(hostKeyError));
				return;
			}
			const cause = error instanceof Error ? error : new Error(String(error));
			reject(isReadyTimeout(cause) ? new Error(readyTimeoutMessage(config.readyTimeout, handshakeComplete)) : cause);
		};
		const onPreReadyClose = () => {
			fail(/* @__PURE__ */ new Error("SSH connection closed before ready"));
		};
		client.once("handshake", () => {
			handshakeComplete = true;
		});
		client.once("ready", () => {
			if (settled) return;
			settled = true;
			client.removeListener?.("close", onPreReadyClose);
			resolve(client);
		});
		client.once("close", onPreReadyClose);
		client.on("keyboard-interactive", (name, instructions, instructionsLang, prompts, finish) => {
			if (onKeyboardInteractive !== void 0) {
				onKeyboardInteractive(name, instructions, instructionsLang, prompts.map((p) => ({
					prompt: p.prompt,
					echo: Boolean(p.echo)
				})), finish);
				return;
			}
			const effectiveKind = authKind ?? (config.password !== void 0 ? "password" : void 0);
			if (!passwordPromptResponded && effectiveKind === "password" && config.password !== void 0 && prompts.length === 1 && !prompts[0].echo && /^(?:.*'s\s+)?password\s*:?\s*$/i.test(prompts[0].prompt.trim())) {
				passwordPromptResponded = true;
				finish([config.password]);
				return;
			}
			fail(/* @__PURE__ */ new Error("Authentication failed (keyboard-interactive): " + (prompts.map((p) => p.prompt.trim()).join(", ") || "unsupported interactive challenge")));
		});
		client.on("error", fail);
		try {
			client.connect(config);
			if (typeof client.setNoDelay === "function") client.setNoDelay(true);
		} catch (error) {
			fail(error);
		}
	});
}
/** Truncate to a UTF-8 byte budget without splitting a code point. */
function sliceUtf8ToBytes(text, maxBytes) {
	if (maxBytes <= 0 || text === "") return "";
	if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
	let bytes = 0;
	let end = 0;
	for (const char of text) {
		const code = char.codePointAt(0);
		const charBytes = code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
		if (bytes + charBytes > maxBytes) break;
		bytes += charBytes;
		end += char.length;
	}
	return text.slice(0, end);
}
function appendDecodedOutput(target, decoded, maxBytes) {
	if (target.truncated || decoded === "") return;
	const usedBytes = target.bytes ?? Buffer.byteLength(target.text, "utf8");
	const decodedBytes = Buffer.byteLength(decoded, "utf8");
	if (usedBytes + decodedBytes > maxBytes) {
		const cut = sliceUtf8ToBytes(decoded, maxBytes - usedBytes);
		target.text += cut + "…[output truncated]";
		target.bytes = maxBytes;
		target.truncated = true;
		return;
	}
	target.text += decoded;
	target.bytes = usedBytes + decodedBytes;
}
function appendOutput(target, chunk, maxBytes, decoder) {
	if (target.truncated) return;
	appendDecodedOutput(target, decoder !== void 0 ? decoder.write(chunk) : chunk.toString("utf8"), maxBytes);
}
function proxyTargetOf(entry) {
	return {
		host: entry.host,
		port: entry.port,
		user: entry.user,
		alias: entry.alias
	};
}
/** Parse `[user@]host[:port]`; IPv6 literals must be bracketed. */
function parseJumpSpec(spec) {
	const trimmed = spec.trim();
	if (trimmed === "") return void 0;
	const at = trimmed.lastIndexOf("@");
	const user = at >= 0 ? trimmed.slice(0, at) : void 0;
	const rest = at >= 0 ? trimmed.slice(at + 1) : trimmed;
	if (rest === "") return void 0;
	let host = rest;
	let portText;
	if (rest.startsWith("[")) {
		const end = rest.indexOf("]");
		if (end < 0) return void 0;
		host = rest.slice(1, end);
		const tail = rest.slice(end + 1);
		if (tail.startsWith(":")) portText = tail.slice(1);
		else if (tail !== "") return void 0;
	} else {
		const colon = rest.indexOf(":");
		if (colon >= 0) {
			host = rest.slice(0, colon);
			portText = rest.slice(colon + 1);
		}
	}
	if (host === "" || /\s/.test(host)) return void 0;
	if (user !== void 0 && /\s/.test(user)) return void 0;
	let port;
	if (portText !== void 0) {
		if (!/^\d+$/.test(portText)) return void 0;
		port = Number(portText);
		if (!Number.isInteger(port) || port < 1 || port > 65535) return void 0;
	}
	return {
		host,
		...port !== void 0 ? { port } : {},
		...user !== void 0 && user !== "" ? { user } : {}
	};
}
/**
* Resolve an alias through its stored entry and any other value as an ad-hoc
* address using the target's credentials. Address hops never inherit the
* target's agent-forwarding opt-in.
*/
function resolveHop(engine, entry, spec) {
	const configured = engine.store.find(spec);
	if (configured !== void 0) return configured;
	const parsed = parseJumpSpec(spec);
	if (parsed === void 0) throw new Error("proxyJump '" + spec + "' is neither a configured alias nor a [user@]host[:port] address");
	const now = Date.now();
	return {
		alias: spec,
		host: parsed.host,
		port: parsed.port ?? 22,
		user: parsed.user ?? process.env.USER ?? entry.user,
		auth: entry.auth,
		proxyJump: [],
		tags: [],
		createdAt: now,
		updatedAt: now
	};
}
function connectEntryWithVerification(engine, entry, sock, onKeyboardInteractive) {
	let hostKeyError;
	return connectClient(buildConnectConfig(entry, sock, engine.opts, engine.knownHosts, (result) => {
		hostKeyError = result.error;
	}), onKeyboardInteractive, entry.auth.kind, () => hostKeyError);
}
/**
* Connect each jump in order, then the target. A ProxyCommand transports its
* own host, so seed the chain from the target or first hop that declares one.
*/
async function connectChain(engine, entry, onKeyboardInteractive) {
	const hops = [];
	const chain = entry.proxyJump;
	if (chain.length > 0 && entry.proxyCommand !== void 0) throw new Error("entry '" + entry.alias + "' declares both proxyCommand and proxyJump — pick one transport per host");
	const transports = [];
	const startTransport = (owner) => {
		if (!engine.opts.allowProxyCommand) throw new Error("ProxyCommand is disabled by security policy (allowProxyCommand is false)");
		const { stream } = startProxyCommand(owner.proxyCommand, proxyTargetOf(owner), { allowProxyCommand: engine.opts.allowProxyCommand });
		transports.push(stream);
		return stream;
	};
	let sock = entry.proxyCommand !== void 0 ? startTransport(entry) : void 0;
	try {
		for (let index = 0; index < chain.length; index += 1) {
			const spec = chain[index];
			const hop = resolveHop(engine, entry, spec);
			if (index > 0 && hop.proxyCommand !== void 0) throw new Error("proxyJump hop '" + spec + "' declares a proxyCommand, which is only supported on the first hop");
			const hopSock = index === 0 && hop.proxyCommand !== void 0 ? startTransport(hop) : sock;
			let hopClient;
			try {
				hopClient = await connectEntryWithVerification(engine, hop, hopSock, onKeyboardInteractive);
			} catch (error) {
				throw new Error("proxyJump hop '" + spec + "' (" + hop.user + "@" + hop.host + ":" + hop.port + "): " + (error instanceof Error ? error.message : String(error)), { cause: error });
			}
			hops.push(hopClient);
			const next = index + 1 < chain.length ? resolveHop(engine, entry, chain[index + 1]) : void 0;
			const nextHost = next !== void 0 ? next.host : entry.host;
			const nextPort = next !== void 0 ? next.port : entry.port;
			sock = await new Promise((resolve, reject) => {
				hopClient.forwardOut("127.0.0.1", 0, nextHost, nextPort, (error, stream) => {
					if (error !== void 0) reject(/* @__PURE__ */ new Error("proxyJump hop '" + spec + "' could not forward to " + nextHost + ":" + nextPort + ": " + error.message));
					else resolve(stream);
				});
			});
		}
	} catch (error) {
		for (const client of hops) client.end();
		for (const stream of transports) try {
			stream.destroy();
		} catch {}
		throw error;
	}
	let target;
	try {
		target = await connectEntryWithVerification(engine, entry, sock, onKeyboardInteractive);
		return {
			client: target,
			hops
		};
	} catch (error) {
		for (const client of hops) client.end();
		for (const stream of transports) try {
			stream.destroy();
		} catch {}
		if (target !== void 0) try {
			target.destroy();
		} catch {}
		throw error;
	}
}
const poolLifecycles = /* @__PURE__ */ new WeakMap();
function lifecycleOf(engine) {
	let state = poolLifecycles.get(engine);
	if (state === void 0) {
		state = {
			disposed: false,
			generations: /* @__PURE__ */ new Map()
		};
		poolLifecycles.set(engine, state);
	}
	return state;
}
/** Prevent an in-flight acquire under stale config from entering the pool after completion. */
function invalidateAlias(engine, alias) {
	const state = lifecycleOf(engine);
	state.generations.set(alias, (state.generations.get(alias) ?? 0) + 1);
	engine.acquireQueue.delete(alias);
}
/** Make in-flight acquires tear down instead of entering a disposed pool. */
function markPoolDisposed(engine) {
	const state = lifecycleOf(engine);
	state.disposed = true;
	engine.acquireQueue.clear();
}
/** Connect or reuse the pooled chain without pinning it. */
async function acquire(engine, alias) {
	if (lifecycleOf(engine).disposed) throw new Error("ssh engine has been disposed");
	const pending = engine.acquireQueue.get(alias);
	if (pending !== void 0) return pending;
	const task = doAcquire(engine, alias);
	engine.acquireQueue.set(alias, task);
	try {
		return await task;
	} finally {
		if (engine.acquireQueue.get(alias) === task) engine.acquireQueue.delete(alias);
	}
}
async function doAcquire(engine, alias) {
	const state = lifecycleOf(engine);
	if (state.disposed) throw new Error("ssh engine has been disposed");
	const gen = state.generations.get(alias) ?? 0;
	const entry = engine.store.find(alias);
	if (entry === void 0) throw new Error("alias '" + alias + "' not found — add it first");
	const { client, hops } = await connectChain(engine, entry);
	const record = {
		client,
		hops,
		idleAt: Date.now(),
		pinned: false,
		broken: false,
		inFlight: 0
	};
	if (state.disposed || (state.generations.get(alias) ?? 0) !== gen) {
		endRecordChain(record);
		throw new Error(state.disposed ? "ssh engine disposed while connecting '" + alias + "'" : "host '" + alias + "' configuration changed while connecting");
	}
	const markBroken = () => {
		record.broken = true;
	};
	const onTargetClosed = () => {
		record.broken = true;
		for (const hop of record.hops) try {
			hop.end();
		} catch {}
	};
	client.on("error", markBroken);
	client.on("close", onTargetClosed);
	for (const hop of hops) {
		hop.on("error", markBroken);
		hop.on("close", markBroken);
	}
	engine.pool.set(alias, record);
	return record;
}
/** Tear down only when the supplied record still owns the alias; a concurrent acquire may have replaced it. */
function disposeRecord(engine, alias, record) {
	const current = engine.pool.get(alias);
	if (record !== void 0 && current !== record) return;
	if (current === void 0) return;
	engine.pool.delete(alias);
	endRecordChain(current);
}
function endRecordChain(record) {
	try {
		record.client.end();
	} catch {}
	for (const hop of record.hops) try {
		hop.end();
	} catch {}
}
/** Close idle connections while preserving pinned and in-flight records. */
function sweepPool(engine) {
	const cutoff = Date.now() - engine.opts.idleTimeoutMs;
	for (const [alias, record] of engine.pool) if (!record.pinned && record.inFlight === 0 && record.idleAt < cutoff) disposeRecord(engine, alias, record);
}
/** Read abort state through a call so TypeScript cannot narrow it across await. */
function isAborted$1(signal) {
	return signal?.aborted === true;
}
/** Race a promise against abort without leaving an unhandled rejection. */
function waitWithSignal(promise, signal) {
	if (signal === void 0) return promise;
	if (signal.aborted) {
		promise.catch(() => void 0);
		return Promise.reject(/* @__PURE__ */ new Error("command cancelled by the caller"));
	}
	return new Promise((resolve, reject) => {
		const onAbort = () => {
			promise.catch(() => void 0);
			reject(/* @__PURE__ */ new Error("command cancelled by the caller"));
		};
		signal.addEventListener("abort", onAbort, { once: true });
		promise.then((value) => {
			signal.removeEventListener("abort", onAbort);
			resolve(value);
		}, (error) => {
			signal.removeEventListener("abort", onAbort);
			reject(error);
		});
	});
}
async function withClient(engine, alias, fn, attempts = 3, signal) {
	let lastError;
	for (let attempt = 1; attempt <= attempts; attempt += 1) {
		if (isAborted$1(signal)) throw new Error("command cancelled by the caller");
		let record = engine.pool.get(alias);
		if (record === void 0 || record.broken) {
			if (record !== void 0) disposeRecord(engine, alias, record);
			record = await waitWithSignal(acquire(engine, alias), signal);
		}
		record.idleAt = Date.now();
		record.inFlight += 1;
		try {
			const result = await fn(record.client);
			record.idleAt = Date.now();
			return result;
		} catch (error) {
			lastError = error;
			if (isAborted$1(signal)) throw error;
			if (!record.broken) throw error;
			disposeRecord(engine, alias, record);
		} finally {
			record.inFlight -= 1;
		}
	}
	throw lastError instanceof Error ? lastError : new Error(String(lastError));
}
async function execCommand(engine, alias, command, timeoutMs, signal) {
	const started = Date.now();
	const cancelledResult = () => ({
		success: false,
		exitCode: null,
		timedOut: false,
		stdout: "",
		stderr: "",
		durationMs: Date.now() - started,
		error: "command cancelled by the caller"
	});
	if (isAborted$1(signal)) return cancelledResult();
	const budget = timeoutMs !== void 0 && timeoutMs > 0 ? timeoutMs : engine.opts.defaultExecTimeoutMs;
	try {
		return await withClient(engine, alias, async (client) => {
			return await new Promise((resolve, reject) => {
				let aborted = signal !== void 0 && signal.aborted;
				let settled = false;
				const stdout = {
					text: "",
					truncated: false,
					bytes: 0
				};
				const stderr = {
					text: "",
					truncated: false,
					bytes: 0
				};
				const stdoutDecoder = new StringDecoder("utf8");
				const stderrDecoder = new StringDecoder("utf8");
				const flushDecoders = () => {
					const outTail = stdoutDecoder.end();
					if (outTail !== "") appendDecodedOutput(stdout, outTail, engine.opts.maxOutputBytes);
					const errTail = stderrDecoder.end();
					if (errTail !== "") appendDecodedOutput(stderr, errTail, engine.opts.maxOutputBytes);
				};
				let timer;
				let kill = () => {};
				const cancelledResult = () => ({
					success: false,
					exitCode: null,
					timedOut: false,
					stdout: stdout.text,
					stderr: stderr.text,
					durationMs: Date.now() - started,
					error: "command cancelled by the caller"
				});
				const settleCancelled = () => {
					if (settled) return;
					settled = true;
					if (timer !== void 0) clearTimeout(timer);
					signal?.removeEventListener("abort", onAbort);
					flushDecoders();
					resolve(cancelledResult());
				};
				const onAbort = () => {
					aborted = true;
					kill();
					settleCancelled();
				};
				if (aborted) {
					settleCancelled();
					return;
				}
				if (signal !== void 0) signal.addEventListener("abort", onAbort, { once: true });
				client.exec(command, (error, stream) => {
					if (error !== void 0) {
						signal?.removeEventListener("abort", onAbort);
						if (aborted) {
							settleCancelled();
							return;
						}
						reject(error);
						return;
					}
					kill = () => {
						try {
							stream.signal("KILL");
						} catch {}
						try {
							stream.close();
						} catch {}
					};
					if (aborted) {
						kill();
						settleCancelled();
						return;
					}
					let timedOut = false;
					const finish = () => {
						if (settled) return;
						settled = true;
						if (timer !== void 0) clearTimeout(timer);
						signal?.removeEventListener("abort", onAbort);
						flushDecoders();
						resolve({
							success: false,
							exitCode: null,
							timedOut,
							stdout: stdout.text,
							stderr: stderr.text,
							durationMs: Date.now() - started,
							error: timedOut ? "command timed out after " + budget + " ms" : void 0,
							...stdout.truncated || stderr.truncated ? { truncated: true } : {}
						});
					};
					timer = setTimeout(() => {
						timedOut = true;
						try {
							stream.signal("KILL");
						} catch {}
						try {
							stream.close();
						} catch {}
						finish();
					}, budget);
					stream.on("data", (chunk) => appendOutput(stdout, chunk, engine.opts.maxOutputBytes, stdoutDecoder));
					stream.stderr.on("data", (chunk) => appendOutput(stderr, chunk, engine.opts.maxOutputBytes, stderrDecoder));
					stream.on("close", (code) => {
						if (settled) return;
						settled = true;
						if (timer !== void 0) clearTimeout(timer);
						signal?.removeEventListener("abort", onAbort);
						flushDecoders();
						if (aborted) {
							resolve(cancelledResult());
							return;
						}
						if (typeof code !== "number" && !timedOut) {
							reject(/* @__PURE__ */ new Error("ssh: connection lost mid-flight (channel closed without an exit status)"));
							return;
						}
						resolve({
							success: code === 0,
							exitCode: code,
							timedOut,
							stdout: stdout.text,
							stderr: stderr.text,
							durationMs: Date.now() - started,
							...stdout.truncated || stderr.truncated ? { truncated: true } : {}
						});
					});
					stream.on("error", (streamError) => {
						if (settled) return;
						settled = true;
						if (timer !== void 0) clearTimeout(timer);
						signal?.removeEventListener("abort", onAbort);
						flushDecoders();
						if (aborted) {
							resolve(cancelledResult());
							return;
						}
						reject(streamError);
					});
				});
			});
		}, void 0, signal);
	} catch (error) {
		if (isAborted$1(signal)) return cancelledResult();
		throw error;
	}
}
//#endregion
//#region src/engine/pty.ts
/** Open a standalone PTY connection so closing the shell cannot tear down pooled exec or tunnel traffic. */
async function openShell(engine, alias, size, onKeyboardInteractive) {
	const entry = engine.store.find(alias);
	if (entry === void 0) throw new Error("alias '" + alias + "' not found — add it first");
	const { client, hops } = await connectChain(engine, entry, onKeyboardInteractive);
	return await new Promise((resolve, reject) => {
		client.shell({
			term: "xterm-256color",
			cols: size.cols,
			rows: size.rows
		}, (error, stream) => {
			if (error !== void 0) {
				try {
					client.end();
				} catch {}
				for (const hop of hops) try {
					hop.end();
				} catch {}
				reject(error);
				return;
			}
			let tornDown = false;
			const teardown = () => {
				if (tornDown) return;
				tornDown = true;
				try {
					client.end();
				} catch {}
				for (const hop of hops) try {
					hop.end();
				} catch {}
			};
			const session = {
				send: (data) => {
					try {
						stream.write(data);
					} catch {}
				},
				resize: (cols, rows) => {
					try {
						stream.setWindow(rows, cols, rows, cols);
					} catch {}
				},
				close: () => {
					try {
						stream.close();
					} catch {}
					teardown();
				},
				pause: () => {
					try {
						stream.pause();
					} catch {}
				},
				resume: () => {
					try {
						stream.resume();
					} catch {}
				}
			};
			stream.on("data", (chunk) => {
				session.onData?.(chunk);
			});
			stream.on("close", (code) => {
				teardown();
				session.onExit?.(code);
			});
			stream.on("error", (streamError) => {
				teardown();
				session.onExit?.(null, streamError instanceof Error ? streamError.message : String(streamError));
			});
			resolve(session);
		});
	});
}
//#endregion
//#region src/engine/sftp.ts
const DIRECTORY_UPLOAD_CONCURRENCY = 4;
const MAX_SFTP_CONCURRENCY = 256;
function normalizeSftpConcurrency(value) {
	if (!Number.isFinite(value)) return DEFAULTS.sftpConcurrency;
	return Math.min(MAX_SFTP_CONCURRENCY, Math.max(1, Math.floor(value)));
}
async function mapWithConcurrency(items, concurrency, worker) {
	if (items.length === 0) return [];
	const limit = Math.min(items.length, Number.isFinite(concurrency) ? Math.max(1, Math.floor(concurrency)) : 1);
	const results = [];
	let cursor = 0;
	let failed = false;
	let firstError;
	const runWorker = async () => {
		while (!failed) {
			const index = cursor;
			cursor += 1;
			if (index >= items.length) return;
			try {
				results[index] = await worker(items[index], index);
			} catch (error) {
				if (!failed) {
					failed = true;
					firstError = error;
				}
				return;
			}
		}
	};
	await Promise.all(Array.from({ length: limit }, () => runWorker()));
	if (failed) throw firstError;
	return results;
}
function walkLocalDir(root) {
	const files = [];
	const visit = (dir) => {
		for (const name of readdirSync(dir)) {
			const full = join(dir, name);
			const stat = lstatSync(full);
			if (stat.isSymbolicLink()) continue;
			if (stat.isDirectory()) visit(full);
			else if (stat.isFile()) files.push(relative(root, full).replaceAll("\\", "/"));
		}
	};
	visit(root);
	return files;
}
async function upload(engine, alias, localPath, remotePath, recursive, onProgress) {
	if (!remotePath.startsWith("/")) throw new Error("remotePath must be an absolute path (got '" + remotePath + "')");
	const local = resolve(localPath);
	if (!existsSync(local)) throw new Error("local path not found: '" + localPath + "'");
	return withClient(engine, alias, (client) => withSftp(client, async (sftp) => {
		const stat = statSync(local);
		const ensuredDirs = /* @__PURE__ */ new Map();
		let files;
		if (stat.isDirectory()) {
			if (!recursive) throw new Error("'" + localPath + "' is a directory — enable recursive upload");
			files = walkLocalDir(local);
			await ensureRemoteDir(sftp, remotePath, ensuredDirs);
		} else {
			files = [""];
			await ensureRemoteDir(sftp, posix.dirname(remotePath), ensuredDirs);
		}
		const baseRemote = remotePath.replace(/\/$/, "");
		const concurrency = normalizeSftpConcurrency(engine.opts.sftpConcurrency);
		const sizes = await mapWithConcurrency(files, DIRECTORY_UPLOAD_CONCURRENCY, async (rel) => {
			const src = rel === "" ? local : join(local, rel);
			const remoteRel = rel.split(/[\\/]/).join("/");
			const dst = rel === "" ? remotePath : baseRemote + "/" + remoteRel;
			if (rel !== "") await ensureRemoteDir(sftp, posix.dirname(dst), ensuredDirs);
			await fastPut(sftp, src, dst, concurrency, onProgress);
			return statSync(src).size;
		});
		let bytes = 0;
		for (const size of sizes) bytes += size;
		return {
			bytes,
			files: files.length
		};
	}));
}
async function download(engine, alias, remotePath, localPath, onProgress, maxBytes) {
	return withClient(engine, alias, (client) => withSftp(client, async (sftp) => {
		const stat = await new Promise((resolve, reject) => {
			sftp.stat(remotePath, (error, stats) => error !== void 0 ? reject(error) : resolve(stats));
		});
		if (stat.isDirectory()) throw new Error("'" + remotePath + "' is a directory — directory download is not supported yet (download individual files)");
		if (maxBytes !== void 0 && typeof stat.size === "number" && stat.size > maxBytes) {
			const err = /* @__PURE__ */ new Error(`remote file exceeds maximum download size (${stat.size} > ${maxBytes} bytes)`);
			err.code = "ERR_DOWNLOAD_TOO_LARGE";
			throw err;
		}
		const local = resolve(localPath);
		if (!existsSync(dirname(local))) mkdirSync(dirname(local), { recursive: true });
		const fileSize = typeof stat.size === "number" && Number.isFinite(stat.size) && stat.size >= 0 ? stat.size : void 0;
		await fastGet(sftp, remotePath, local, engine.opts.sftpConcurrency, onProgress, fileSize);
		const bytes = statSync(local).size;
		if (maxBytes !== void 0 && bytes > maxBytes) {
			const err = /* @__PURE__ */ new Error(`downloaded file exceeds maximum download size (${bytes} > ${maxBytes} bytes)`);
			err.code = "ERR_DOWNLOAD_TOO_LARGE";
			throw err;
		}
		return { bytes };
	}));
}
async function ls(engine, alias, path) {
	return withClient(engine, alias, (client) => withSftp(client, async (sftp) => {
		return await new Promise((resolve, reject) => {
			sftp.readdir(path, (error, list) => {
				if (error !== void 0) {
					reject(error);
					return;
				}
				resolve(list.map((item) => ({
					name: item.filename,
					type: item.attrs.isDirectory() ? "dir" : item.attrs.isFile() ? "file" : "other",
					size: item.attrs.size,
					mtimeMs: item.attrs.mtime * 1e3,
					mode: item.attrs.mode
				})));
			});
		});
	}));
}
/** Release each SFTP channel exactly once so transfers cannot exhaust sshd's MaxSessions cap. */
async function withSftp(client, run) {
	const sftp = await sftpChannel(client);
	let ended = false;
	const endOnce = () => {
		if (ended) return;
		ended = true;
		try {
			sftp.end();
		} catch {}
	};
	sftp.once("close", endOnce);
	try {
		return await run(sftp);
	} finally {
		endOnce();
	}
}
function sftpChannel(client) {
	return new Promise((resolve, reject) => {
		client.sftp((error, sftp) => error !== void 0 ? reject(error) : resolve(sftp));
	});
}
function normalizeRemoteDir(remote) {
	const cleaned = remote.replace(/\/+$/, "");
	return cleaned === "" ? "/" : cleaned;
}
function recordEnsuredPrefixes(segments, upToIndex, ensuredDirs) {
	if (ensuredDirs === void 0) return;
	for (let index = 0; index <= upToIndex; index += 1) {
		const dir = "/" + segments.slice(0, index + 1).join("/");
		if (!ensuredDirs.has(dir)) ensuredDirs.set(dir, Promise.resolve());
	}
}
function statRemote(sftp, path) {
	return new Promise((resolve) => {
		sftp.stat(path, (error) => {
			resolve(error === void 0);
		});
	});
}
function mkdirRemote(sftp, path) {
	return new Promise((resolve, reject) => {
		sftp.mkdir(path, (error) => {
			if (error !== void 0) reject(error);
			else resolve();
		});
	});
}
async function ensureOneDir(sftp, current, skipInitialStat) {
	if (!skipInitialStat && await statRemote(sftp, current)) return;
	try {
		await mkdirRemote(sftp, current);
	} catch (error) {
		if (!await statRemote(sftp, current)) throw error;
	}
}
function memoizedDir(ensuredDirs, dir, create) {
	const existing = ensuredDirs.get(dir);
	if (existing !== void 0) return existing;
	const pending = create().catch((error) => {
		if (ensuredDirs.get(dir) === pending) ensuredDirs.delete(dir);
		throw error;
	});
	ensuredDirs.set(dir, pending);
	return pending;
}
/** Create a remote directory chain with a stat fast path and an in-flight promise cache. */
function ensureRemoteDir(sftp, remote, ensuredDirs) {
	const normalized = normalizeRemoteDir(remote);
	if (normalized === "/") return Promise.resolve();
	if (ensuredDirs !== void 0) return memoizedDir(ensuredDirs, normalized, () => ensureCachedDir(sftp, normalized, ensuredDirs));
	return ensureUncachedDir(sftp, normalized);
}
async function ensureCachedDir(sftp, normalized, ensuredDirs) {
	const segments = normalized.slice(1).split("/").filter((segment) => segment !== "");
	if (segments.length === 0) return;
	if (segments.length > 1 && await statRemote(sftp, normalized)) {
		recordEnsuredPrefixes(segments, segments.length - 1, ensuredDirs);
		return;
	}
	if (segments.length > 1) {
		await ensureRemoteDir(sftp, "/" + segments.slice(0, -1).join("/"), ensuredDirs);
		await ensureOneDir(sftp, normalized, true);
		return;
	}
	await ensureOneDir(sftp, normalized, false);
}
async function ensureUncachedDir(sftp, normalized) {
	const segments = normalized.slice(1).split("/").filter((segment) => segment !== "");
	if (segments.length === 0) return;
	if (segments.length > 1 && await statRemote(sftp, normalized)) return;
	for (let index = 0; index < segments.length; index += 1) await ensureOneDir(sftp, "/" + segments.slice(0, index + 1).join("/"), segments.length > 1 && index === segments.length - 1);
}
function fastTransfer(sftp, kind, src, dst, concurrency, onProgress, fileSize) {
	return new Promise((resolve, reject) => {
		const safeConcurrency = normalizeSftpConcurrency(concurrency);
		const file = kind === "put" ? dst : src;
		const finalSize = () => statSync(kind === "put" ? src : dst).size;
		let last = 0;
		let lastEmit = 0;
		let prevEmit = Date.now();
		if (kind === "put") onProgress?.({
			phase: "transferring",
			file,
			transferred: 0,
			total: statSync(src).size,
			percent: 0
		});
		const step = (transferred, _chunk, total) => {
			const now = Date.now();
			if (now - lastEmit < 100 && transferred < total) return;
			lastEmit = now;
			const windowSec = (now - prevEmit) / 1e3;
			onProgress?.({
				phase: "transferring",
				file,
				transferred,
				total,
				percent: total > 0 ? Math.round(transferred / total * 1e3) / 10 : 0,
				speedBps: windowSec > 0 ? Math.round((transferred - last) / windowSec) : void 0
			});
			prevEmit = now;
			last = transferred;
		};
		const done = (error) => {
			if (error !== void 0 && error !== null) {
				onProgress?.({
					phase: "error",
					file,
					transferred: 0,
					total: 0,
					percent: 0,
					error: String(error)
				});
				reject(error);
			} else {
				const size = finalSize();
				onProgress?.({
					phase: "done",
					file,
					transferred: size,
					total: size,
					percent: 100
				});
				resolve();
			}
		};
		if (kind === "put") sftp.fastPut(src, dst, {
			concurrency: safeConcurrency,
			step
		}, done);
		else sftp.fastGet(src, dst, fileSize !== void 0 ? {
			concurrency: safeConcurrency,
			step,
			fileSize
		} : {
			concurrency: safeConcurrency,
			step
		}, done);
	});
}
function fastPut(sftp, src, dst, concurrency, onProgress) {
	return fastTransfer(sftp, "put", src, dst, concurrency, onProgress);
}
function fastGet(sftp, src, dst, concurrency, onProgress, fileSize) {
	return fastTransfer(sftp, "get", src, dst, concurrency, onProgress, fileSize);
}
//#endregion
//#region src/engine/tunnel.ts
function destroyQuietly(target) {
	try {
		target.destroy();
	} catch {}
}
/**
* Idempotently retire a tunnel after its SSH link dies. Registry membership
* guards late callbacks, and no teardown error may escape a net connection
* handler because that would terminate the Host process.
*/
function abortTunnel(engine, id) {
	try {
		stopTunnel(engine, id);
	} catch {}
}
/** Start a local port-forward tunnel bound to 127.0.0.1. */
async function startTunnel(engine, alias, options) {
	if (!Number.isInteger(options.remotePort) || options.remotePort < 1 || options.remotePort > 65535) throw new Error("remotePort must be an integer in 1..65535");
	if (options.localPort !== void 0 && (!Number.isInteger(options.localPort) || options.localPort < 1 || options.localPort > 65535)) throw new Error("localPort must be an integer in 1..65535");
	if (engine.store.find(alias) === void 0) throw new Error("alias '" + alias + "' not found — add it first");
	const remoteHost = options.remoteHost ?? "127.0.0.1";
	const id = "tun-" + engine.nextTunnelId;
	engine.nextTunnelId += 1;
	const info = {
		id,
		alias,
		localPort: 0,
		remoteHost,
		remotePort: options.remotePort,
		state: "connecting",
		startedAt: Date.now()
	};
	const existing = engine.pool.get(alias);
	if (existing !== void 0 && existing.broken) disposeRecord(engine, alias, existing);
	const record = engine.pool.get(alias) ?? await acquire(engine, alias);
	const client = record.client;
	const sockets = /* @__PURE__ */ new Set();
	const onLinkClosed = () => {
		abortTunnel(engine, id);
	};
	const detachLink = () => {
		client.off("close", onLinkClosed);
	};
	const server = createServer((socket) => {
		socket.on("error", () => {
			destroyQuietly(socket);
		});
		sockets.add(socket);
		socket.on("close", () => {
			sockets.delete(socket);
		});
		if (record.broken) {
			destroyQuietly(socket);
			abortTunnel(engine, id);
			return;
		}
		try {
			client.forwardOut("127.0.0.1", 0, remoteHost, options.remotePort, (error, stream) => {
				if (error !== void 0) {
					destroyQuietly(socket);
					return;
				}
				if (socket.destroyed) {
					try {
						stream.close();
					} catch {}
					destroyQuietly(stream);
					return;
				}
				const destroy = () => {
					destroyQuietly(socket);
					try {
						stream.close();
					} catch {}
				};
				stream.on("error", destroy);
				stream.on("close", destroy);
				socket.on("close", destroy);
				stream.pipe(socket).pipe(stream);
			});
		} catch {
			destroyQuietly(socket);
			abortTunnel(engine, id);
		}
	});
	record.inFlight += 1;
	try {
		await new Promise((resolve, reject) => {
			server.once("error", reject);
			server.listen(options.localPort ?? 0, "127.0.0.1", () => {
				server.removeListener("error", reject);
				resolve();
			});
		});
	} catch (error) {
		record.inFlight -= 1;
		if (!record.pinned && record.inFlight === 0) disposeRecord(engine, alias, record);
		throw error;
	}
	record.pinned = true;
	record.inFlight -= 1;
	server.on("error", () => {
		abortTunnel(engine, id);
	});
	const address = server.address();
	info.localPort = typeof address === "object" && address !== null ? address.port : 0;
	info.state = "forwarding";
	engine.tunnels.set(id, {
		info,
		server,
		alias,
		record,
		sockets,
		detachLink
	});
	client.once("close", onLinkClosed);
	if (record.broken) {
		info.state = "failed";
		info.error = "ssh link closed while the tunnel was starting";
		abortTunnel(engine, id);
	}
	return info;
}
function listTunnels(engine) {
	return [...engine.tunnels.values()].map((tunnel) => ({ ...tunnel.info }));
}
function stopTunnel(engine, id) {
	const tunnel = engine.tunnels.get(id);
	if (tunnel === void 0) return false;
	engine.tunnels.delete(id);
	try {
		tunnel.detachLink?.();
	} catch {}
	try {
		tunnel.server.close();
	} catch {}
	for (const socket of tunnel.sockets) destroyQuietly(socket);
	tunnel.sockets.clear();
	if (![...engine.tunnels.values()].some((candidate) => candidate.record === tunnel.record)) if (engine.pool.get(tunnel.alias) === tunnel.record) if (!tunnel.record.broken && tunnel.record.inFlight > 0) {
		tunnel.record.pinned = false;
		tunnel.record.idleAt = Date.now();
	} else disposeRecord(engine, tunnel.alias, tunnel.record);
	else endRecordChain(tunnel.record);
	return true;
}
function stopAllTunnels(engine, alias) {
	let count = 0;
	for (const [id, tunnel] of [...engine.tunnels]) if (alias === void 0 || tunnel.alias === alias) {
		stopTunnel(engine, id);
		count += 1;
	}
	return count;
}
//#endregion
//#region src/engine/cluster.ts
function normalizeStringList(values) {
	if (!Array.isArray(values)) return void 0;
	return values.filter((value) => typeof value === "string").map((value) => value.trim()).filter((value) => value !== "");
}
function hasClusterSelector(options) {
	const aliases = normalizeStringList(options.aliases);
	if (aliases !== void 0 && aliases.length > 0) return true;
	if (typeof options.environment === "string" && options.environment.trim() !== "") return true;
	const tags = normalizeStringList(options.tags);
	return tags !== void 0 && tags.length > 0;
}
async function cluster(engine, options) {
	const aliases = normalizeStringList(options.aliases);
	const environment = typeof options.environment === "string" && options.environment.trim() !== "" ? options.environment.trim() : void 0;
	const tags = normalizeStringList(options.tags);
	if (!hasClusterSelector({
		aliases,
		environment,
		tags
	})) throw new Error("ssh_cluster requires aliases, environment, or tags to limit the target set");
	let targets = engine.store.listSummaries();
	if (aliases !== void 0 && aliases.length > 0) targets = targets.filter((entry) => aliases.includes(entry.alias));
	if (environment !== void 0) targets = targets.filter((entry) => entry.environment === environment);
	if (tags !== void 0 && tags.length > 0) targets = targets.filter((entry) => tags.every((tag) => entry.tags.includes(tag)));
	if (targets.length === 0) return [];
	if (options.maxWorkers !== void 0 && (!Number.isInteger(options.maxWorkers) || options.maxWorkers < 1)) throw new Error("maxWorkers must be a positive integer");
	const workers = Math.min(engine.opts.defaultMaxWorkers, options.maxWorkers ?? engine.opts.defaultMaxWorkers, targets.length);
	const results = [];
	const queue = [...targets];
	const run = async () => {
		while (queue.length > 0) {
			const entry = queue.shift();
			try {
				const result = await execCommand(engine, entry.alias, options.command, options.timeoutMs, options.signal);
				results.push({
					alias: entry.alias,
					ok: result.success,
					exitCode: result.exitCode,
					timedOut: result.timedOut,
					stdout: result.stdout,
					stderr: result.stderr,
					durationMs: result.durationMs,
					...result.error !== void 0 ? { error: result.error } : {},
					...result.truncated === true ? { truncated: true } : {}
				});
			} catch (error) {
				results.push({
					alias: entry.alias,
					ok: false,
					error: error instanceof Error ? error.message : String(error)
				});
			}
		}
	};
	await Promise.all(Array.from({ length: workers }, () => run()));
	return results;
}
//#endregion
//#region src/engine/stream-exec.ts
const DEFAULT_TIMEOUT_MS = 3e4;
const DEFAULT_MAX_STDOUT_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES = 128 * 1024;
function isAborted(signal) {
	return signal?.aborted === true;
}
function appendBounded(chunks, currentBytes, maxBytes, incoming) {
	if (incoming.length === 0) return {
		bytes: currentBytes,
		truncated: false
	};
	if (currentBytes >= maxBytes) return {
		bytes: currentBytes,
		truncated: true
	};
	const remaining = maxBytes - currentBytes;
	if (incoming.length <= remaining) {
		chunks.push(incoming);
		return {
			bytes: currentBytes + incoming.length,
			truncated: false
		};
	}
	chunks.push(incoming.subarray(0, remaining));
	return {
		bytes: maxBytes,
		truncated: true
	};
}
async function execStreamCommand(engine, alias, command, options = {}) {
	const started = Date.now();
	const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const idleTimeoutMs = options.idleTimeoutMs ?? 0;
	const maxStdoutBytes = options.maxStdoutBytes ?? DEFAULT_MAX_STDOUT_BYTES;
	const maxStderrBytes = options.maxStderrBytes ?? DEFAULT_MAX_STDERR_BYTES;
	const collectStdout = options.collectStdout ?? true;
	const attempts = options.attempts ?? 1;
	const signal = options.signal;
	if (isAborted(signal)) return {
		success: false,
		exitCode: null,
		timedOut: false,
		cancelled: true,
		stdout: Buffer.alloc(0),
		stderr: "",
		durationMs: 0,
		truncated: false,
		error: "command cancelled by the caller"
	};
	try {
		return await withClient(engine, alias, (client) => new Promise((resolve, reject) => {
			const outChunks = [];
			const errChunks = [];
			let outBytes = 0;
			let errBytes = 0;
			let stdoutSpill;
			let stderrSpill;
			let stdoutSpillFailed = false;
			let stderrSpillFailed = false;
			let spillsSealed = false;
			let stdoutOverflowPath;
			let stderrOverflowPath;
			let truncated = false;
			let settled = false;
			let timedOut = false;
			let aborted = isAborted(signal);
			let activeStream;
			let wallTimer;
			let idleTimer;
			const clearTimers = () => {
				if (wallTimer !== void 0) {
					clearTimeout(wallTimer);
					wallTimer = void 0;
				}
				if (idleTimer !== void 0) {
					clearTimeout(idleTimer);
					idleTimer = void 0;
				}
			};
			const killStream = () => {
				if (activeStream === void 0) return;
				try {
					activeStream.signal("TERM");
				} catch {}
				try {
					activeStream.end();
				} catch {}
				try {
					activeStream.close();
				} catch {}
				try {
					activeStream.destroy();
				} catch {}
			};
			const buildResult = (code, error) => {
				if (!spillsSealed) {
					spillsSealed = true;
					const overflow = options.overflow;
					if (overflow !== void 0 && stdoutSpill !== void 0) {
						stdoutOverflowPath = stdoutSpill.commit(overflow.toolCallId);
						stdoutSpill = void 0;
					}
					if (overflow !== void 0 && stderrSpill !== void 0) {
						stderrOverflowPath = stderrSpill.commit(overflow.toolCallId);
						stderrSpill = void 0;
					}
				}
				return {
					success: !timedOut && !aborted && code === 0 && error === void 0,
					exitCode: code,
					timedOut,
					cancelled: aborted,
					stdout: collectStdout ? Buffer.concat(outChunks, outBytes) : Buffer.alloc(0),
					stderr: Buffer.concat(errChunks, errBytes).toString("utf8"),
					durationMs: Date.now() - started,
					truncated,
					...stdoutOverflowPath !== void 0 ? { stdoutOverflowPath } : {},
					...stderrOverflowPath !== void 0 ? { stderrOverflowPath } : {},
					...error !== void 0 ? { error } : {}
				};
			};
			const settle = (result) => {
				if (settled) return;
				settled = true;
				clearTimers();
				signal?.removeEventListener("abort", onAbort);
				resolve(result);
			};
			const triggerTimeout = (reason) => {
				if (settled) return;
				timedOut = true;
				killStream();
				settle(buildResult(null, reason));
			};
			const bumpIdleTimer = () => {
				if (idleTimeoutMs <= 0 || settled) return;
				if (idleTimer !== void 0) clearTimeout(idleTimer);
				idleTimer = setTimeout(() => {
					triggerTimeout(`remote stream idle timeout after ${idleTimeoutMs}ms`);
				}, idleTimeoutMs);
				idleTimer.unref?.();
			};
			const onAbort = () => {
				if (settled) return;
				aborted = true;
				killStream();
				settle(buildResult(null, "command cancelled by the caller"));
			};
			if (aborted) {
				settle(buildResult(null, "command cancelled by the caller"));
				return;
			}
			signal?.addEventListener("abort", onAbort, { once: true });
			if (timeoutMs > 0) {
				wallTimer = setTimeout(() => {
					triggerTimeout(`remote command timed out after ${timeoutMs}ms`);
				}, timeoutMs);
				wallTimer.unref?.();
			}
			bumpIdleTimer();
			client.exec(command, (error, stream) => {
				if (error !== void 0) {
					clearTimers();
					signal?.removeEventListener("abort", onAbort);
					if (settled) return;
					if (aborted) {
						settle(buildResult(null, "command cancelled by the caller"));
						return;
					}
					settled = true;
					reject(error);
					return;
				}
				activeStream = stream;
				if (aborted || timedOut || settled) {
					killStream();
					return;
				}
				stream.on("data", (chunk) => {
					if (settled) return;
					const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
					bumpIdleTimer();
					const overflow = options.overflow;
					if (overflow !== void 0 && !stdoutSpillFailed && (outBytes + buf.byteLength > maxStdoutBytes || stdoutSpill !== void 0)) {
						if (stdoutSpill === void 0) {
							stdoutSpill = overflow.store.openSpill("stdout-" + alias);
							if (stdoutSpill === void 0) stdoutSpillFailed = true;
							else for (const prior of outChunks) if (!stdoutSpill.write(prior)) {
								stdoutSpill.discard();
								stdoutSpill = void 0;
								stdoutSpillFailed = true;
								break;
							}
						}
						if (stdoutSpill !== void 0 && !stdoutSpill.write(buf)) {
							stdoutSpill.discard();
							stdoutSpill = void 0;
							stdoutSpillFailed = true;
						}
					}
					if (collectStdout) {
						const next = appendBounded(outChunks, outBytes, maxStdoutBytes, buf);
						outBytes = next.bytes;
						if (next.truncated) truncated = true;
					}
					options.onStdout?.(buf);
				});
				stream.stderr.on("data", (chunk) => {
					if (settled) return;
					const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
					bumpIdleTimer();
					const overflow = options.overflow;
					if (overflow !== void 0 && !stderrSpillFailed && (errBytes + buf.byteLength > maxStderrBytes || stderrSpill !== void 0)) {
						if (stderrSpill === void 0) {
							stderrSpill = overflow.store.openSpill("stderr-" + alias);
							if (stderrSpill === void 0) stderrSpillFailed = true;
							else for (const prior of errChunks) if (!stderrSpill.write(prior)) {
								stderrSpill.discard();
								stderrSpill = void 0;
								stderrSpillFailed = true;
								break;
							}
						}
						if (stderrSpill !== void 0 && !stderrSpill.write(buf)) {
							stderrSpill.discard();
							stderrSpill = void 0;
							stderrSpillFailed = true;
						}
					}
					const next = appendBounded(errChunks, errBytes, maxStderrBytes, buf);
					errBytes = next.bytes;
					if (next.truncated) truncated = true;
					options.onStderr?.(buf);
				});
				stream.on("close", (code) => {
					if (settled) return;
					settle(buildResult(code));
				});
				stream.on("error", (streamError) => {
					if (settled) return;
					clearTimers();
					signal?.removeEventListener("abort", onAbort);
					if (aborted) {
						settle(buildResult(null, "command cancelled by the caller"));
						return;
					}
					settled = true;
					reject(streamError);
				});
				if (options.stdin !== void 0) {
					const payload = typeof options.stdin === "string" ? Buffer.from(options.stdin, "utf8") : options.stdin;
					stream.end(payload);
				}
			});
		}), attempts, signal);
	} catch (error) {
		if (isAborted(signal)) return {
			success: false,
			exitCode: null,
			timedOut: false,
			cancelled: true,
			stdout: Buffer.alloc(0),
			stderr: "",
			durationMs: Date.now() - started,
			truncated: false,
			error: "command cancelled by the caller"
		};
		throw error;
	}
}
/**
* Open a long-lived exec channel on the pooled connection. One in-flight pool slot is
* held until the channel closes so the idle sweep cannot drop the transport underneath it.
* Interactive commands are never replayed: the channel is opened with a single attempt.
*/
async function openExecChannelCommand(engine, alias, command, options = {}) {
	const signal = options.signal;
	if (signal?.aborted) throw new Error("command cancelled by the caller");
	const OPEN_TIMEOUT_MS = 15e3;
	const dataListeners = /* @__PURE__ */ new Set();
	const stderrListeners = /* @__PURE__ */ new Set();
	const errorListeners = /* @__PURE__ */ new Set();
	const closeListeners = /* @__PURE__ */ new Set();
	let closed = false;
	let opened = false;
	let resolveOpen;
	let rejectOpen;
	let finishLifetime;
	let innerResolve;
	let activeStream;
	const openedPromise = new Promise((resolve, reject) => {
		resolveOpen = resolve;
		rejectOpen = reject;
	});
	new Promise((resolve) => {
		finishLifetime = resolve;
	});
	const settleInner = () => {
		innerResolve?.();
		innerResolve = void 0;
	};
	const teardownStream = (stream) => {
		if (stream === void 0) return;
		try {
			stream.signal("TERM");
		} catch {}
		try {
			stream.end();
		} catch {}
		try {
			stream.close();
		} catch {}
		try {
			stream.destroy();
		} catch {}
	};
	const finish = (code, error) => {
		if (closed) return;
		closed = true;
		signal?.removeEventListener("abort", onAbort);
		if (!opened) {
			opened = true;
			rejectOpen?.(error ?? /* @__PURE__ */ new Error("remote channel closed before opening"));
		} else if (error !== void 0) for (const listener of errorListeners) listener(error);
		for (const listener of closeListeners) listener(code);
		finishLifetime?.();
	};
	const onAbort = () => {
		if (closed) return;
		teardownStream(activeStream);
		settleInner();
		finish(null, opened ? void 0 : /* @__PURE__ */ new Error("command cancelled by the caller"));
	};
	if (signal !== void 0) {
		signal.addEventListener("abort", onAbort, { once: true });
		if (signal.aborted) onAbort();
	}
	withClient(engine, alias, (client) => new Promise((resolve) => {
		innerResolve = resolve;
		if (closed || isAborted(signal)) {
			const done = innerResolve;
			innerResolve = void 0;
			done();
			return;
		}
		client.exec(command, (error, stream) => {
			if (error !== void 0) {
				finish(null, error);
				settleInner();
				return;
			}
			if (closed || isAborted(signal)) {
				try {
					stream.close();
				} catch {}
				try {
					stream.destroy();
				} catch {}
				settleInner();
				return;
			}
			activeStream = stream;
			const channel = {
				write(data) {
					return stream.write(data);
				},
				end() {
					try {
						stream.end();
					} catch {}
				},
				close() {
					try {
						stream.signal("TERM");
					} catch {}
					try {
						stream.end();
					} catch {}
					try {
						stream.close();
					} catch {}
					try {
						stream.destroy();
					} catch {}
				},
				get closed() {
					return closed;
				},
				onData(listener) {
					dataListeners.add(listener);
					return () => {
						dataListeners.delete(listener);
					};
				},
				onStderr(listener) {
					stderrListeners.add(listener);
					return () => {
						stderrListeners.delete(listener);
					};
				},
				onError(listener) {
					errorListeners.add(listener);
					return () => {
						errorListeners.delete(listener);
					};
				},
				onClose(listener) {
					closeListeners.add(listener);
					return () => {
						closeListeners.delete(listener);
					};
				}
			};
			stream.on("data", (chunk) => {
				if (closed) return;
				const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
				for (const listener of dataListeners) listener(buf);
			});
			stream.stderr.on("data", (chunk) => {
				if (closed) return;
				const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
				for (const listener of stderrListeners) listener(buf);
			});
			stream.on("close", (code) => {
				finish(code);
				settleInner();
			});
			stream.on("error", (streamError) => {
				finish(null, streamError);
				settleInner();
			});
			if (isAborted(signal)) {
				onAbort();
				return;
			}
			if (!opened) {
				opened = true;
				resolveOpen?.(channel);
			}
		});
	}), 1, signal).catch((error) => {
		const err = error instanceof Error ? error : new Error(String(error));
		settleInner();
		finish(null, err);
	});
	let openTimer;
	const openTimeout = new Promise((_, reject) => {
		openTimer = setTimeout(() => {
			const error = /* @__PURE__ */ new Error("the remote session channel did not open in time");
			teardownStream(activeStream);
			settleInner();
			finish(null, error);
			reject(error);
		}, OPEN_TIMEOUT_MS);
		openTimer.unref?.();
	});
	try {
		return await Promise.race([openedPromise, openTimeout]);
	} finally {
		if (openTimer !== void 0) clearTimeout(openTimer);
	}
}
//#endregion
//#region src/engine.ts
var SshEngine = class {
	store;
	knownHosts;
	opts;
	pool = /* @__PURE__ */ new Map();
	acquireQueue = /* @__PURE__ */ new Map();
	tunnels = /* @__PURE__ */ new Map();
	nextTunnelId = 1;
	sweepTimer;
	constructor(store, options) {
		this.store = store;
		const { knownHosts, ...rest } = options ?? {};
		this.knownHosts = knownHosts ?? new KnownHostsStore();
		this.opts = {
			...DEFAULTS,
			...rest
		};
		this.sweepTimer = setInterval(() => sweepPool(this), Math.max(1e4, this.opts.idleTimeoutMs / 4));
		this.sweepTimer.unref?.();
	}
	/** Apply the pre-ready ceiling to future connects; pooled connections keep serving until they reconnect. */
	setConnectTimeout(timeoutMs) {
		this.opts.connectTimeoutMs = timeoutMs;
	}
	/** Update ProxyCommand execution permission for future connects. */
	setAllowProxyCommand(allow) {
		this.opts.allowProxyCommand = allow;
	}
	/** Update SSH host key verification policy for future connects. */
	setHostKeyPolicy(policy) {
		this.opts.hostKeyPolicy = policy;
	}
	/** Secret-free host list, optionally filtered by query. */
	list(query) {
		return this.store.listSummaries(query);
	}
	find(alias) {
		return this.store.findSummary(alias);
	}
	async exec(alias, command, timeoutMs, signal) {
		return execCommand(this, alias, command, timeoutMs, signal);
	}
	async execStream(alias, command, options) {
		return execStreamCommand(this, alias, command, options);
	}
	async openExecChannel(alias, command, options) {
		return openExecChannelCommand(this, alias, command, options);
	}
	async cluster(options) {
		return cluster(this, options);
	}
	/** Open a PTY shell on a standalone connection outside the pool. */
	async openShell(alias, size, onKeyboardInteractive) {
		return openShell(this, alias, size, onKeyboardInteractive);
	}
	async upload(alias, localPath, remotePath, recursive, onProgress) {
		return upload(this, alias, localPath, remotePath, recursive, onProgress);
	}
	async download(alias, remotePath, localPath, onProgress, maxBytes) {
		return download(this, alias, remotePath, localPath, onProgress, maxBytes);
	}
	async ls(alias, path) {
		return ls(this, alias, path);
	}
	/** Start a local port-forward tunnel bound to 127.0.0.1. */
	async startTunnel(alias, options) {
		return startTunnel(this, alias, options);
	}
	listTunnels() {
		return listTunnels(this);
	}
	stopTunnel(id) {
		return stopTunnel(this, id);
	}
	stopAllTunnels(alias) {
		return stopAllTunnels(this, alias);
	}
	/** Stop tunnels and close the pooled connection so deleted or changed hosts cannot keep stale authentication. */
	dropAlias(alias) {
		invalidateAlias(this, alias);
		stopAllTunnels(this, alias);
		disposeRecord(this, alias);
	}
	async test(alias) {
		const started = Date.now();
		try {
			const result = await this.exec(alias, "echo ok", 1e4);
			return result.success ? {
				ok: true,
				latencyMs: result.durationMs
			} : {
				ok: false,
				latencyMs: result.durationMs,
				error: "remote exit code " + result.exitCode
			};
		} catch (error) {
			return {
				ok: false,
				latencyMs: Date.now() - started,
				error: error instanceof Error ? error.message : String(error)
			};
		}
	}
	dispose() {
		markPoolDisposed(this);
		if (this.sweepTimer !== void 0) clearInterval(this.sweepTimer);
		for (const id of [...this.tunnels.keys()]) stopTunnel(this, id);
		for (const alias of [...this.pool.keys()]) disposeRecord(this, alias);
	}
};
//#endregion
//#region src/engine/terminal-sessions.ts
/**
* The Host owns PTY sessions across view detach and reattach. Reap detached
* sessions after an idle window and retain exited ones briefly so a returning
* view can replay the final screen.
*/
/** Pause the shell above this attached-socket buffer size. */
const BACKPRESSURE_HIGH_WATER = 1024 * 1024;
/** Resume only after every attached socket drains below this size. */
const BACKPRESSURE_LOW_WATER = 512 * 1024;
const DEFAULT_MAX_BUFFER_BYTES = 256 * 1024;
const DEFAULT_IDLE_MS = 600 * 1e3;
const DEFAULT_EXIT_GRACE_MS = 60 * 1e3;
function clampDimension(value, min, fallback) {
	if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
	return Math.max(min, Math.trunc(value));
}
var TerminalSessionRegistry = class {
	sessions = /* @__PURE__ */ new Map();
	deps;
	maxBufferBytes;
	idleMs;
	exitGraceMs;
	constructor(deps) {
		this.deps = deps;
		this.maxBufferBytes = deps.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES;
		this.idleMs = deps.idleMs ?? DEFAULT_IDLE_MS;
		this.exitGraceMs = deps.exitGraceMs ?? DEFAULT_EXIT_GRACE_MS;
	}
	async open(ws, alias, size) {
		const session = {
			id: randomBytes(9).toString("hex"),
			alias,
			sockets: /* @__PURE__ */ new Set(),
			decoder: new StringDecoder("utf8"),
			buffer: [],
			bufferChunkBytes: [],
			bufferHead: 0,
			bufferBytes: 0,
			paused: false,
			exited: false
		};
		session.onDrain = () => {
			if (session.paused) this.applyBackpressure(session);
		};
		this.sessions.set(session.id, session);
		this.bind(ws, session);
		try {
			const shell = await this.deps.openShell(alias, size, this.keyboardInteractive(session));
			if (!this.sessions.has(session.id)) {
				shell.close();
				return;
			}
			session.shell = shell;
			shell.onData = (data) => {
				const text = session.decoder.write(data);
				if (text !== "") this.pushOutput(session, text);
			};
			shell.onExit = (code, error) => {
				this.finish(session, code, error);
			};
			this.send(session, {
				type: "ready",
				alias,
				sessionId: session.id
			});
		} catch (error) {
			this.send(session, {
				type: "exit",
				code: null,
				error: error instanceof Error ? error.message : String(error)
			});
			this.end(session);
		}
	}
	/** Attach and replay scrollback; return false for an expired or reaped session. */
	attach(ws, sessionId, size) {
		const session = this.sessions.get(sessionId);
		if (session === void 0) return false;
		this.bind(ws, session);
		this.clearReap(session);
		for (let index = session.bufferHead; index < session.buffer.length; index += 1) this.sendPayload(session, ws, JSON.stringify({
			type: "output",
			data: session.buffer[index]
		}));
		this.sendPayload(session, ws, JSON.stringify({
			type: "ready",
			alias: session.alias,
			sessionId: session.id
		}));
		if (session.exited) {
			this.sendPayload(session, ws, JSON.stringify({
				type: "exit",
				code: session.exit?.code ?? null,
				error: session.exit?.error
			}));
			this.scheduleReap(session, this.exitGraceMs);
		} else {
			session.shell?.resize(clampDimension(size.cols, 2, 80), clampDimension(size.rows, 1, 24));
			this.applyBackpressure(session);
		}
		return true;
	}
	dispose() {
		for (const session of [...this.sessions.values()]) this.end(session);
		this.sessions.clear();
	}
	size() {
		return this.sessions.size;
	}
	bind(ws, session) {
		session.sockets.add(ws);
		ws.on("message", (data) => {
			let frame;
			try {
				frame = JSON.parse(String(data));
			} catch {
				return;
			}
			if (typeof frame !== "object" || frame === null) return;
			if (frame.type === "input") {
				if (typeof frame.data === "string") session.shell?.send(frame.data);
			} else if (frame.type === "resize") session.shell?.resize(clampDimension(frame.cols, 2, 80), clampDimension(frame.rows, 1, 24));
			else if (frame.type === "auth_response") {
				const finish = session.pendingAuthFinish;
				session.pendingAuthFinish = void 0;
				const responses = Array.isArray(frame.responses) ? frame.responses.filter((item) => typeof item === "string") : [];
				try {
					finish?.(responses);
				} catch {}
			} else if (frame.type === "close") this.end(session);
			else if (frame.type === "detach") this.detach(ws);
		});
		ws.on("close", () => {
			this.detach(ws);
		});
		ws.on("error", () => {
			this.detach(ws);
		});
	}
	/** Remove one socket while keeping the Host shell alive. */
	detach(ws) {
		for (const session of this.sessions.values()) {
			if (!session.sockets.delete(ws)) continue;
			if (session.sockets.size === 0) this.scheduleReap(session, session.exited ? this.exitGraceMs : this.idleMs);
			if (session.paused) this.applyBackpressure(session);
			return;
		}
	}
	end(session) {
		this.clearReap(session);
		this.sessions.delete(session.id);
		if (session.pendingAuthFinish !== void 0) {
			const finish = session.pendingAuthFinish;
			session.pendingAuthFinish = void 0;
			try {
				finish([]);
			} catch {}
		}
		for (const ws of [...session.sockets]) {
			session.sockets.delete(ws);
			try {
				ws.close(1e3);
			} catch {}
		}
		try {
			session.shell?.close();
		} catch {}
	}
	/** Mark the session exited and retain it briefly for reattach. */
	finish(session, code, error) {
		if (session.exited) return;
		const tail = session.decoder.end();
		if (tail !== "") this.pushOutput(session, tail);
		session.exited = true;
		session.exit = {
			code,
			error
		};
		this.send(session, {
			type: "exit",
			code,
			error
		});
		for (const ws of [...session.sockets]) {
			session.sockets.delete(ws);
			try {
				ws.close(1e3);
			} catch {}
		}
		this.scheduleReap(session, this.exitGraceMs);
	}
	/** Keep at most maxBytes from the tail without splitting UTF-8 characters. */
	trimTailToUtf8Bytes(data, maxBytes) {
		if (maxBytes <= 0) return {
			text: "",
			bytes: 0
		};
		const buf = Buffer.from(data, "utf8");
		if (buf.byteLength <= maxBytes) return {
			text: data,
			bytes: buf.byteLength
		};
		let start = buf.byteLength - maxBytes;
		while (start < buf.byteLength && (buf[start] & 192) === 128) start += 1;
		const tail = buf.subarray(start);
		return {
			text: tail.toString("utf8"),
			bytes: tail.byteLength
		};
	}
	/** Append to the constant-time replay ring while enforcing the byte cap. */
	pushOutput(session, data) {
		const chunkBytes = Buffer.byteLength(data, "utf8");
		if (chunkBytes > this.maxBufferBytes) {
			const trimmed = this.trimTailToUtf8Bytes(data, this.maxBufferBytes);
			session.buffer = trimmed.text === "" ? [] : [trimmed.text];
			session.bufferChunkBytes = trimmed.text === "" ? [] : [trimmed.bytes];
			session.bufferHead = 0;
			session.bufferBytes = trimmed.bytes;
		} else {
			session.buffer.push(data);
			session.bufferChunkBytes.push(chunkBytes);
			session.bufferBytes += chunkBytes;
			while (session.bufferBytes > this.maxBufferBytes && session.buffer.length - session.bufferHead > 1) {
				session.bufferBytes -= session.bufferChunkBytes[session.bufferHead];
				session.bufferHead += 1;
			}
			if (session.bufferHead >= 64 && session.bufferHead * 2 >= session.buffer.length) {
				session.buffer = session.buffer.slice(session.bufferHead);
				session.bufferChunkBytes = session.bufferChunkBytes.slice(session.bufferHead);
				session.bufferHead = 0;
			}
		}
		this.send(session, {
			type: "output",
			data
		});
	}
	send(session, frame) {
		const payload = JSON.stringify(frame);
		for (const ws of session.sockets) this.sendPayload(session, ws, payload);
		this.applyBackpressure(session);
	}
	sendPayload(session, ws, payload) {
		if (ws.readyState !== WebSocket.OPEN) return;
		try {
			if ((session.paused || ws.bufferedAmount + payload.length > BACKPRESSURE_LOW_WATER) && session.onDrain !== void 0) ws.send(payload, session.onDrain);
			else ws.send(payload);
		} catch {}
	}
	applyBackpressure(session) {
		const shell = session.shell;
		if (shell === void 0 || session.exited) return;
		let high = false;
		let low = true;
		for (const ws of session.sockets) {
			if (ws.bufferedAmount > BACKPRESSURE_HIGH_WATER) high = true;
			if (ws.bufferedAmount > BACKPRESSURE_LOW_WATER) low = false;
		}
		if (high && !session.paused) {
			session.paused = true;
			shell.pause();
		} else if (low && session.paused) {
			session.paused = false;
			shell.resume();
		}
	}
	/** Route a keyboard-interactive challenge through an attached socket. */
	keyboardInteractive(session) {
		return (name, instructions, _lang, prompts, finish) => {
			session.pendingAuthFinish = finish;
			this.send(session, {
				type: "auth_prompt",
				name,
				instructions,
				prompts: prompts.map((p) => ({
					prompt: p.prompt,
					echo: p.echo
				}))
			});
		};
	}
	scheduleReap(session, delayMs) {
		this.clearReap(session);
		const timer = setTimeout(() => {
			session.reapTimer = void 0;
			if (session.sockets.size > 0) return;
			this.end(session);
		}, delayMs);
		timer.unref?.();
		session.reapTimer = timer;
	}
	clearReap(session) {
		if (session.reapTimer !== void 0) {
			clearTimeout(session.reapTimer);
			session.reapTimer = void 0;
		}
	}
};
//#endregion
//#region src/backup.ts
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
const BACKUP_FORMAT = "dsh-ssh-backup";
const BACKUP_VERSION = 1;
const BACKUP_AAD = "dsh-ssh-backup:v1";
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MIN_PASSPHRASE_LENGTH = 8;
function deriveKey(passphrase, salt, n = SCRYPT_N, r = SCRYPT_R, p = SCRYPT_P) {
	return scryptSync(passphrase, salt, KEY_BYTES, {
		N: n,
		r,
		p,
		maxmem: 64 * 1024 * 1024
	});
}
function encryptSecrets(payload, passphrase) {
	if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) throw new Error(`backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
	const salt = randomBytes(SALT_BYTES);
	const iv = randomBytes(IV_BYTES);
	const cipher = createCipheriv("aes-256-gcm", deriveKey(passphrase, salt), iv);
	cipher.setAAD(Buffer.from(BACKUP_AAD, "utf8"));
	const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
	const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
	return {
		kdf: "scrypt",
		salt: salt.toString("base64"),
		iv: iv.toString("base64"),
		tag: cipher.getAuthTag().toString("base64"),
		ciphertext: ciphertext.toString("base64"),
		n: SCRYPT_N,
		r: SCRYPT_R,
		p: SCRYPT_P
	};
}
function decryptSecrets(blob, passphrase) {
	if (!passphrase || typeof passphrase !== "string") throw new Error("backup passphrase is required to decrypt credentials");
	if (blob.kdf !== "scrypt" || !blob.salt || !blob.iv || !blob.tag || !blob.ciphertext) throw new Error("invalid encrypted backup payload");
	const salt = Buffer.from(blob.salt, "base64");
	const iv = Buffer.from(blob.iv, "base64");
	const tag = Buffer.from(blob.tag, "base64");
	const ciphertext = Buffer.from(blob.ciphertext, "base64");
	const decipher = createDecipheriv("aes-256-gcm", deriveKey(passphrase, salt, blob.n || SCRYPT_N, blob.r || SCRYPT_R, blob.p || SCRYPT_P), iv);
	decipher.setAAD(Buffer.from(BACKUP_AAD, "utf8"));
	decipher.setAuthTag(tag);
	let plain;
	try {
		plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
	} catch {
		throw new Error("incorrect backup passphrase or corrupted backup file");
	}
	return JSON.parse(plain.toString("utf8"));
}
function stripHostSecrets(entry) {
	return {
		...entry,
		auth: {
			kind: entry.auth.kind,
			...entry.auth.keyPath !== void 0 ? { keyPath: entry.auth.keyPath } : {},
			...entry.auth.agentPath !== void 0 ? { agentPath: entry.auth.agentPath } : {},
			...entry.auth.managedKeyId !== void 0 ? { managedKeyId: entry.auth.managedKeyId } : {}
		}
	};
}
function stripKeySecrets(entry) {
	return {
		...entry,
		source: entry.source ?? (entry.path ? "path" : "inline"),
		...entry.path !== void 0 ? { path: entry.path } : {},
		privateKey: void 0,
		passphrase: void 0
	};
}
/** Render a secret-free OpenSSH `~/.ssh/config` text representation of configured hosts. */
function renderSshConfig(hosts) {
	const blocks = [];
	for (const h of hosts) {
		const lines = [
			`Host ${h.alias}`,
			`  HostName ${h.host}`,
			`  User ${h.user}`,
			`  Port ${h.port}`
		];
		if (h.auth.kind === "key" && h.auth.keyPath) lines.push(`  IdentityFile ${h.auth.keyPath}`);
		else if (h.auth.kind === "agent" && h.auth.agentPath) lines.push(`  IdentityAgent ${h.auth.agentPath}`);
		if (h.proxyJump) lines.push(`  ProxyJump ${h.proxyJump}`);
		if (h.proxyCommand) lines.push(`  ProxyCommand ${h.proxyCommand}`);
		if (h.forwardAgent) lines.push("  ForwardAgent yes");
		blocks.push(lines.join("\n"));
	}
	return blocks.join("\n\n") + (blocks.length > 0 ? "\n" : "");
}
/** Build a portable backup JSON object from the local stores. */
function buildBackup(store, knownHosts, options) {
	const includeHosts = options.includeHosts !== false;
	const includeKeys = options.includeKeys !== false;
	const includeSecrets = options.includeSecrets === true;
	const bundlePathKeys = includeSecrets && options.bundlePathKeys === true;
	const includeKnownHosts = options.includeKnownHosts !== false;
	const rawHosts = includeHosts ? store.list() : [];
	const rawKeys = includeKeys ? store.listKeysWithSecrets() : [];
	const rawKnown = includeKnownHosts ? knownHosts.list().filter((e) => e.source !== "ssh_known_hosts" && e.status === "trusted") : [];
	const secretPayload = {
		hostSecrets: {},
		keySecrets: {}
	};
	const exportedHosts = rawHosts.map((host) => {
		if (includeSecrets) {
			const s = {};
			if (host.auth.password !== void 0) s.password = host.auth.password;
			if (host.auth.passphrase !== void 0) s.passphrase = host.auth.passphrase;
			if (host.auth.privateKey !== void 0) s.privateKey = host.auth.privateKey;
			else if (bundlePathKeys && host.auth.kind === "key" && host.auth.keyPath) {
				const resolved = expandHome(host.auth.keyPath);
				if (existsSync(resolved)) s.privateKey = readFileSync(resolved, "utf8");
			}
			if (Object.keys(s).length > 0) secretPayload.hostSecrets[host.alias] = s;
		}
		const stripped = stripHostSecrets(host);
		if (bundlePathKeys && secretPayload.hostSecrets[host.alias]?.privateKey) delete stripped.auth.keyPath;
		return stripped;
	});
	const exportedKeys = rawKeys.map((key) => {
		if (includeSecrets) {
			const s = {};
			if (key.passphrase !== void 0) s.passphrase = key.passphrase;
			if (key.privateKey !== void 0) s.privateKey = key.privateKey;
			else if (bundlePathKeys && key.path) {
				const resolved = expandHome(key.path);
				if (existsSync(resolved)) s.privateKey = readFileSync(resolved, "utf8");
			}
			if (Object.keys(s).length > 0) secretPayload.keySecrets[key.id] = s;
		}
		const stripped = stripKeySecrets(key);
		if (bundlePathKeys && secretPayload.keySecrets[key.id]?.privateKey) {
			stripped.source = "inline";
			delete stripped.path;
		}
		return stripped;
	});
	const hasSecrets = includeSecrets;
	return {
		format: BACKUP_FORMAT,
		version: BACKUP_VERSION,
		exportedAt: (/* @__PURE__ */ new Date()).toISOString(),
		encrypted: hasSecrets,
		included: {
			hosts: includeHosts,
			keys: includeKeys,
			secrets: hasSecrets,
			knownHosts: includeKnownHosts
		},
		...includeHosts ? { hosts: exportedHosts } : {},
		...includeKeys ? { keys: exportedKeys } : {},
		...includeKnownHosts ? { knownHosts: rawKnown } : {},
		...hasSecrets ? { secrets: encryptSecrets(secretPayload, options.passphrase ?? "") } : {}
	};
}
function validateBackupShape(raw) {
	if (typeof raw !== "object" || raw === null) throw new Error("backup must be a JSON object");
	const obj = raw;
	if (obj.format !== BACKUP_FORMAT || obj.version !== BACKUP_VERSION) throw new Error("unsupported backup format or version (expected dsh-ssh-backup v1)");
	if (typeof obj.included !== "object" || obj.included === null) throw new Error("backup is missing included metadata");
	return raw;
}
function makeUniqueName(base, existing, suffix = "-imported") {
	let candidate = `${base}${suffix}`;
	let counter = 2;
	while (existing.has(candidate)) {
		candidate = `${base}${suffix}-${counter}`;
		counter += 1;
	}
	return candidate;
}
/** Read-only preview: validates structure, optionally decrypts secrets, and reports conflicts. */
function previewBackup(store, knownHosts, raw, passphrase) {
	const backup = validateBackupShape(raw);
	const warnings = [];
	let needsPassphrase = false;
	let decrypted;
	if (backup.encrypted && backup.secrets) if (!passphrase) needsPassphrase = true;
	else decrypted = decryptSecrets(backup.secrets, passphrase);
	const existingAliases = new Set(store.listSummaries().map((h) => h.alias));
	const existingKeys = new Set(store.listKeys().map((k) => k.name.toLowerCase()));
	const existingKnown = /* @__PURE__ */ new Map();
	for (const entry of knownHosts.list()) if (entry.status === "trusted") existingKnown.set(entry.hostKey, entry);
	const hosts = (backup.hosts ?? []).map((h) => {
		const conflict = existingAliases.has(h.alias);
		const hasBundledKey = decrypted?.hostSecrets[h.alias]?.privateKey !== void 0;
		if (h.auth.kind === "key" && h.auth.keyPath && !hasBundledKey && !existsSync(expandHome(h.auth.keyPath))) warnings.push(`Host "${h.alias}": keyPath not found on this machine (${h.auth.keyPath})`);
		return {
			id: h.alias,
			label: `${h.alias} (${h.user}@${h.host}:${h.port})`,
			conflict,
			...conflict ? { detail: "alias exists" } : {}
		};
	});
	const keys = (backup.keys ?? []).map((k) => {
		const conflict = existingKeys.has(k.name.toLowerCase());
		const hasBundled = decrypted?.keySecrets[k.id]?.privateKey !== void 0;
		if ((k.source ?? "path") === "path" && k.path && !hasBundled && !existsSync(expandHome(k.path))) warnings.push(`Key "${k.name}": path not found on this machine (${k.path})`);
		return {
			id: k.id,
			label: `${k.name} (${k.source ?? "path"})`,
			conflict,
			...conflict ? { detail: "key name exists" } : {}
		};
	});
	const knownHostItems = (backup.knownHosts ?? []).map((e) => {
		const current = existingKnown.get(e.hostKey);
		const conflict = current !== void 0;
		const mismatch = current !== void 0 && current.fingerprint !== e.fingerprint;
		if (mismatch) warnings.push(`Host key mismatch for ${e.hostKey}: existing ${current.fingerprint} vs backup ${e.fingerprint}`);
		return {
			id: e.hostKey,
			label: `${e.hostKey} (${e.keyType})`,
			conflict,
			mismatch,
			...mismatch ? { detail: "fingerprint mismatch" } : conflict ? { detail: "already trusted" } : {}
		};
	});
	return {
		encrypted: backup.encrypted,
		needsPassphrase,
		included: backup.included,
		exportedAt: backup.exportedAt,
		hosts,
		keys,
		knownHosts: knownHostItems,
		warnings
	};
}
/** Import backup into local stores with conflict strategy, auto `.bak` backup, and local re-encryption. */
function importBackup(store, knownHosts, raw, options) {
	const backup = validateBackupShape(raw);
	const strategy = options.strategy ?? "skip";
	const overwriteKnownHosts = options.overwriteKnownHosts === true;
	let decrypted;
	if (backup.encrypted && backup.secrets) decrypted = decryptSecrets(backup.secrets, options.passphrase ?? "");
	const backupPath = store.createLocalBackup();
	const affectedAliases = [];
	const keyResult = {
		added: 0,
		overwritten: 0,
		renamed: 0,
		skipped: 0
	};
	const hostResult = {
		added: 0,
		overwritten: 0,
		renamed: 0,
		skipped: 0
	};
	const knownResult = {
		added: 0,
		overwritten: 0,
		skipped: 0,
		mismatchBlocked: 0
	};
	const keyIdMap = /* @__PURE__ */ new Map();
	const inlineKeyMaterial = /* @__PURE__ */ new Map();
	if (backup.keys && backup.keys.length > 0) {
		const currentKeys = store.listKeys();
		const keyByName = new Map(currentKeys.map((k) => [k.name.toLowerCase(), k]));
		const takenNames = new Set(currentKeys.map((k) => k.name));
		for (const item of backup.keys) {
			const secret = decrypted?.keySecrets[item.id];
			const privateKey = secret?.privateKey;
			const passphrase = secret?.passphrase;
			const source = privateKey !== void 0 ? "inline" : item.source ?? "path";
			if (source === "inline" && !privateKey) {
				keyResult.skipped += 1;
				continue;
			}
			const existing = keyByName.get(item.name.toLowerCase());
			if (existing) {
				if (strategy === "skip") {
					keyIdMap.set(item.id, existing.id);
					keyResult.skipped += 1;
					continue;
				}
				if (strategy === "overwrite") {
					const updated = store.updateKey(existing.id, {
						name: item.name,
						source,
						...source === "path" ? { path: item.path } : { privateKey },
						passphrase: passphrase ?? "",
						note: item.note
					});
					keyIdMap.set(item.id, updated.id);
					if (source === "inline" && privateKey) inlineKeyMaterial.set(updated.id, {
						privateKey,
						passphrase
					});
					keyResult.overwritten += 1;
					continue;
				}
				const newName = makeUniqueName(item.name, takenNames);
				takenNames.add(newName);
				const created = store.createKey({
					name: newName,
					source,
					...source === "path" ? { path: item.path } : { privateKey },
					passphrase,
					note: item.note
				});
				keyIdMap.set(item.id, created.id);
				if (source === "inline" && privateKey) inlineKeyMaterial.set(created.id, {
					privateKey,
					passphrase
				});
				keyResult.renamed += 1;
				continue;
			}
			takenNames.add(item.name);
			const created = store.createKey({
				name: item.name,
				source,
				...source === "path" ? { path: item.path } : { privateKey },
				passphrase,
				note: item.note
			});
			keyIdMap.set(item.id, created.id);
			if (source === "inline" && privateKey) inlineKeyMaterial.set(created.id, {
				privateKey,
				passphrase
			});
			keyResult.added += 1;
		}
	}
	for (const localKey of store.listKeysWithSecrets()) if (localKey.source === "inline" && localKey.privateKey && !inlineKeyMaterial.has(localKey.id)) inlineKeyMaterial.set(localKey.id, {
		privateKey: localKey.privateKey,
		passphrase: localKey.passphrase
	});
	if (backup.hosts && backup.hosts.length > 0) {
		const existingAliases = new Set(store.listSummaries().map((h) => h.alias));
		for (const h of backup.hosts) {
			const secret = decrypted?.hostSecrets[h.alias];
			const mappedManagedKeyId = h.auth.managedKeyId ? keyIdMap.get(h.auth.managedKeyId) ?? h.auth.managedKeyId : void 0;
			const managedInline = mappedManagedKeyId ? inlineKeyMaterial.get(mappedManagedKeyId) : void 0;
			const resolvedPrivateKey = h.auth.kind === "key" ? secret?.privateKey ?? managedInline?.privateKey : void 0;
			const resolvedPassphrase = h.auth.kind === "key" ? secret?.passphrase ?? managedInline?.passphrase : void 0;
			const auth = {
				kind: h.auth.kind,
				...h.auth.kind === "key" && !resolvedPrivateKey && h.auth.keyPath ? { keyPath: h.auth.keyPath } : {},
				...h.auth.kind === "key" && resolvedPrivateKey ? { privateKey: resolvedPrivateKey } : {},
				...h.auth.kind === "key" && resolvedPassphrase ? { passphrase: resolvedPassphrase } : {},
				...h.auth.kind === "key" && mappedManagedKeyId ? { managedKeyId: mappedManagedKeyId } : {},
				...h.auth.kind === "password" && secret?.password ? { password: secret.password } : {},
				...h.auth.kind === "agent" && h.auth.agentPath ? { agentPath: h.auth.agentPath } : {}
			};
			const payload = {
				alias: h.alias,
				host: h.host,
				port: h.port,
				user: h.user,
				auth,
				description: h.description,
				tags: h.tags,
				environment: h.environment,
				proxyJump: h.proxyJump,
				proxyCommand: h.proxyCommand,
				forwardAgent: h.forwardAgent
			};
			if (existingAliases.has(h.alias)) {
				if (strategy === "skip") {
					hostResult.skipped += 1;
					continue;
				}
				if (strategy === "overwrite") {
					store.update(h.alias, payload);
					affectedAliases.push(h.alias);
					hostResult.overwritten += 1;
					continue;
				}
				const newAlias = makeUniqueName(h.alias, existingAliases);
				existingAliases.add(newAlias);
				store.create({
					...payload,
					alias: newAlias
				});
				hostResult.renamed += 1;
				continue;
			}
			existingAliases.add(h.alias);
			store.create(payload);
			hostResult.added += 1;
		}
	}
	if (backup.knownHosts && backup.knownHosts.length > 0) {
		const existingMap = new Map(knownHosts.list().map((e) => [e.hostKey, e]));
		for (const e of backup.knownHosts) {
			const current = existingMap.get(e.hostKey);
			if (!current) {
				knownHosts.trust({
					host: e.host,
					port: e.port,
					keyType: e.keyType,
					fingerprint: e.fingerprint,
					source: e.source === "tofu" ? "tofu" : "manual"
				});
				knownResult.added += 1;
				continue;
			}
			if (current.fingerprint === e.fingerprint) {
				knownResult.skipped += 1;
				continue;
			}
			if (!overwriteKnownHosts) {
				knownResult.mismatchBlocked += 1;
				continue;
			}
			knownHosts.trust({
				host: e.host,
				port: e.port,
				keyType: e.keyType,
				fingerprint: e.fingerprint,
				source: e.source === "tofu" ? "tofu" : "manual"
			});
			knownResult.overwritten += 1;
		}
	}
	return {
		ok: true,
		...backupPath !== void 0 ? { backupPath } : {},
		hosts: hostResult,
		keys: keyResult,
		knownHosts: knownResult,
		affectedAliases
	};
}
//#endregion
//#region src/key-gen.ts
/**
* Pure Node.js OpenSSH Ed25519 keypair generator and safe authorized_keys deploy command builder.
* Zero external dependencies.
*/
/** Encode a Buffer or UTF-8 string as an SSH uint32 length-prefixed string. */
function sshString(data) {
	const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
	const len = Buffer.alloc(4);
	len.writeUInt32BE(buf.length, 0);
	return Buffer.concat([len, buf]);
}
/** Encode an unsigned 32-bit integer in big-endian SSH wire format. */
function sshUint32(value) {
	const buf = Buffer.alloc(4);
	buf.writeUInt32BE(value >>> 0, 0);
	return buf;
}
/**
* Extract raw 32-byte Ed25519 public key and 32-byte private seed from Node DER exports.
* SPKI DER for Ed25519 is 44 bytes (last 32 bytes are the raw public key).
* PKCS8 DER for Ed25519 is 48 bytes (last 32 bytes are the raw private seed).
*/
function extractEd25519Raw(publicDer, privateDer) {
	if (publicDer.length < 32 || privateDer.length < 32) throw new Error("unexpected Ed25519 DER key length");
	return {
		pubRaw: publicDer.subarray(publicDer.length - 32),
		seedRaw: privateDer.subarray(privateDer.length - 32)
	};
}
/** Wrap base64 output at 70 characters per line as OpenSSH does. */
function wrapBase64(b64, width = 70) {
	const lines = [];
	for (let i = 0; i < b64.length; i += width) lines.push(b64.slice(i, i + width));
	return lines.join("\n");
}
/**
* Generate an Ed25519 keypair encoded in standard OpenSSH format.
* Compatible directly with `ssh2`, OpenSSH `sshd`, and `~/.ssh/authorized_keys`.
*/
function generateOpenSshEd25519KeyPair(comment = "") {
	const safeComment = comment.replace(/[\r\n\0]/g, "").trim().slice(0, 128);
	const { publicKey: pubObj, privateKey: privObj } = generateKeyPairSync("ed25519");
	const { pubRaw, seedRaw } = extractEd25519Raw(pubObj.export({
		type: "spki",
		format: "der"
	}), privObj.export({
		type: "pkcs8",
		format: "der"
	}));
	const pubBlob = Buffer.concat([sshString("ssh-ed25519"), sshString(pubRaw)]);
	const publicKey = safeComment === "" ? `ssh-ed25519 ${pubBlob.toString("base64")}` : `ssh-ed25519 ${pubBlob.toString("base64")} ${safeComment}`;
	const fingerprint = "SHA256:" + createHash("sha256").update(pubBlob).digest("base64").replace(/=+$/, "");
	const magic = Buffer.from("openssh-key-v1\0", "ascii");
	const checkInt = randomBytes(4).readUInt32BE(0);
	const priv64 = Buffer.concat([seedRaw, pubRaw]);
	let privBlock = Buffer.concat([
		sshUint32(checkInt),
		sshUint32(checkInt),
		sshString("ssh-ed25519"),
		sshString(pubRaw),
		sshString(priv64),
		sshString(safeComment)
	]);
	const blockSize = 8;
	const padLen = (blockSize - privBlock.length % blockSize) % blockSize;
	if (padLen > 0) {
		const pad = Buffer.alloc(padLen);
		for (let i = 0; i < padLen; i += 1) pad[i] = i + 1;
		privBlock = Buffer.concat([privBlock, pad]);
	}
	const privateKey = [
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		wrapBase64(Buffer.concat([
			magic,
			sshString("none"),
			sshString("none"),
			sshString(Buffer.alloc(0)),
			sshUint32(1),
			sshString(pubBlob),
			sshString(privBlock)
		]).toString("base64")),
		"-----END OPENSSH PRIVATE KEY-----",
		""
	].join("\n");
	createPublicKey(pubObj.export({
		type: "spki",
		format: "pem"
	}));
	return {
		publicKey,
		privateKey,
		fingerprint
	};
}
/** Single-quote a string safely for POSIX `/bin/sh`. */
function shellSingleQuote(value) {
	return "'" + value.replaceAll("'", "'\"'\"'") + "'";
}
/**
* Build an idempotent POSIX shell command that appends `publicKey` to `~/.ssh/authorized_keys`
* with strict `0700`/`0600` permissions. Prints `ALREADY_PRESENT` or `DEPLOYED`.
*/
function buildAuthorizedKeysDeployCommand(publicKey) {
	const cleanKey = publicKey.replace(/[\r\n\0]/g, "").trim();
	if (!cleanKey.startsWith("ssh-ed25519 ")) throw new Error("only ssh-ed25519 public keys are supported for auto-deploy");
	return [
		"umask 077",
		"mkdir -p \"$HOME/.ssh\"",
		"chmod 700 \"$HOME/.ssh\"",
		"touch \"$HOME/.ssh/authorized_keys\"",
		"chmod 600 \"$HOME/.ssh/authorized_keys\"",
		`KEY=${shellSingleQuote(cleanKey)}`,
		"if grep -qxF \"$KEY\" \"$HOME/.ssh/authorized_keys\" 2>/dev/null; then",
		"  echo ALREADY_PRESENT",
		"else",
		"  printf \"\\n%s\\n\" \"$KEY\" >> \"$HOME/.ssh/authorized_keys\"",
		"  echo DEPLOYED",
		"fi"
	].join("\n");
}
//#endregion
//#region src/http.ts
const DEFAULT_JSON_BODY_MAX_BYTES = 64 * 1024;
const JSON_HEADERS = {
	"content-type": "application/json; charset=utf-8",
	"referrer-policy": "no-referrer"
};
/**
* Returns null for empty, invalid, oversized, or (with objectOnly) non-object bodies.
* Overflow abandons the request without draining it; callers must not read it again.
*/
async function readJsonBody(req, opts = {}) {
	const maxBytes = opts.maxBytes ?? DEFAULT_JSON_BODY_MAX_BYTES;
	const chunks = [];
	let size = 0;
	for await (const chunk of req) {
		const buffer = chunk;
		size += buffer.length;
		if (size > maxBytes) {
			req.destroy();
			return null;
		}
		chunks.push(buffer);
	}
	const text = Buffer.concat(chunks).toString("utf8");
	if (text === "") return null;
	try {
		const parsed = JSON.parse(text);
		if (opts.objectOnly && !isJsonObject(parsed)) return null;
		return parsed;
	} catch {
		return null;
	}
}
function isJsonObject(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
/** Writes JSON with the shared headers; caller headers may append or override them. */
function writeJson(res, status, body, headers = {}) {
	const payload = JSON.stringify(body);
	res.writeHead(status, {
		...JSON_HEADERS,
		...headers
	});
	res.end(payload);
}
//#endregion
//#region src/loopback.ts
function isIPv4Loopback(v4) {
	const parts = v4.split(".");
	return parts.length === 4 && parts[0] === "127" && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}
function isLoopbackAddress(address) {
	if (address === void 0) return false;
	const normalized = address.toLowerCase();
	if (normalized === "::1") return true;
	if (normalized.startsWith("::ffff:")) return isIPv4Loopback(normalized.slice(7));
	return isIPv4Loopback(normalized);
}
function isLoopbackHostname(hostname) {
	if (hostname === "localhost" || hostname === "[::1]") return true;
	return isIPv4Loopback(hostname);
}
function isProxiedRequest(request) {
	return request.headers["cf-connecting-ip"] !== void 0 || request.headers["x-forwarded-for"] !== void 0 || request.headers["forwarded"] !== void 0 || request.headers["x-real-ip"] !== void 0 || request.headers["true-client-ip"] !== void 0;
}
function parseHostHeader(host) {
	if (typeof host !== "string" || host.length === 0) return void 0;
	if (/[\s@/\\?#]/.test(host)) return void 0;
	try {
		return new URL("http://" + host);
	} catch {
		return;
	}
}
/**
* Refuses forwarded requests because a proxy makes the socket and Host describe the proxy, not the client.
*/
function isLoopbackRequest(request) {
	if (!isLoopbackAddress(request.socket.remoteAddress)) return false;
	if (isProxiedRequest(request)) return false;
	const hostUrl = parseHostHeader(request.headers.host);
	if (hostUrl === void 0) return false;
	if (!isLoopbackHostname(hostUrl.hostname)) return false;
	if (request.headers["sec-fetch-site"] === "cross-site") return false;
	const origin = request.headers.origin;
	if (origin === void 0) return true;
	try {
		return new URL(origin).host === hostUrl.host;
	} catch {
		return false;
	}
}
//#endregion
//#region src/connection-trust.ts
function resolveConnection(ctx) {
	try {
		const lookup = ctx.get;
		const candidate = typeof lookup === "function" ? lookup.call(ctx, "connection", false) ?? lookup.call(ctx, "connection") : ctx.connection;
		if (candidate === void 0 || candidate === null || typeof candidate !== "object") return void 0;
		const service = candidate;
		return typeof service.admit === "function" ? service : void 0;
	} catch {
		return;
	}
}
function connectionAdmits(connection, request) {
	if (connection === void 0 || typeof connection.admit !== "function") return false;
	try {
		const admission = connection.admit(request);
		return admission.rejection === void 0 && "peer" in admission && admission.peer !== void 0;
	} catch {
		return false;
	}
}
/**
* Captures connection in a scope that injects connection.authentication, because admit(request) resolves it through the calling fiber.
* Falls back to an optional bare lookup when that service is absent.
*/
function captureConnection(ctx, effectName) {
	let captured;
	const inject = ctx.inject;
	if (typeof inject === "function") inject.call(ctx, ["connection", "connection.authentication"], (scoped) => {
		scoped.effect(() => {
			captured = resolveConnection(scoped);
			return () => {
				captured = void 0;
			};
		}, effectName);
	});
	return () => captured ?? resolveConnection(ctx);
}
//#endregion
//#region src/protocol.ts
const SSH_API = {
	hosts: "/api/dsh-ssh/hosts",
	keys: "/api/dsh-ssh/keys",
	keyGenerateDeploy: "/api/dsh-ssh/keys/generate-deploy",
	knownHosts: "/api/dsh-ssh/known-hosts",
	backupExport: "/api/dsh-ssh/backup/export",
	backupPreview: "/api/dsh-ssh/backup/preview",
	backupImport: "/api/dsh-ssh/backup/import",
	importSshConfig: "/api/dsh-ssh/hosts/import-ssh-config",
	test: "/api/dsh-ssh/test",
	exec: "/api/dsh-ssh/exec",
	cluster: "/api/dsh-ssh/cluster",
	upload: "/api/dsh-ssh/upload",
	download: "/api/dsh-ssh/download",
	ls: "/api/dsh-ssh/ls",
	tunnel: "/api/dsh-ssh/tunnel",
	terminal: "/api/dsh-ssh/terminal"
};
//#endregion
//#region src/routes.ts
/**
* Every route executes remote operations and must pass the strict loopback and
* same-origin fence (or Host connection trust when trustHostConnection is explicitly enabled).
*/
/** Upload and download bodies are staged to disk around SFTP transfers. */
const MAX_UPLOAD_BYTES = 4 * 1024 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES = MAX_UPLOAD_BYTES;
/** The webserver hands over a raw upgraded socket, so terminal upgrades require real RFC 6455 framing. */
const terminalWss = new WebSocketServer({ noServer: true });
function queryParam(url, name) {
	const value = url.searchParams.get(name);
	return value === null ? void 0 : value;
}
function safeAttachmentFilename(raw) {
	let clean = "";
	for (let i = 0; i < raw.length; i += 1) {
		const code = raw.charCodeAt(i);
		if (code < 32 || code === 127 || code === 34 || code === 92) continue;
		clean += raw[i];
	}
	return clean === "" ? "download" : clean;
}
function makeRoutes(deps) {
	const { store, engine } = deps;
	const staging = deps.stagingDir ?? join(tmpdir(), "dsh-ssh-uploads");
	const maxUploadBytes = deps.maxUploadBytes ?? MAX_UPLOAD_BYTES;
	const maxDownloadBytes = deps.maxDownloadBytes ?? MAX_DOWNLOAD_BYTES;
	mkdirSync(staging, {
		recursive: true,
		mode: 448
	});
	const allowed = (req) => isLoopbackRequest(req) || deps.trustHostConnection?.() === true && connectionAdmits(deps.connection?.(), req);
	/** Require the loopback fence (or opted-in Host connection trust), then the expected method. */
	const guard = (req, res, method) => {
		if (!allowed(req)) {
			writeJson(res, 403, { error: "forbidden: loopback-only" });
			return false;
		}
		if (req.method !== method) {
			writeJson(res, 405, { error: `method not allowed: ${req.method}` });
			return false;
		}
		return true;
	};
	const routes = [
		{
			kind: "exact",
			path: SSH_API.hosts,
			handler: async (req, res) => {
				const method = req.method ?? "GET";
				if (!allowed(req)) {
					writeJson(res, 403, { error: "forbidden: loopback-only" });
					return;
				}
				const url = new URL(req.url ?? "/", "http://localhost");
				if (method === "GET") {
					try {
						writeJson(res, 200, { hosts: store.listPanelSummaries(queryParam(url, "query")) });
					} catch (error) {
						writeJson(res, 503, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method === "POST") {
					const body = await readJsonBody(req);
					if (body === null) {
						writeJson(res, 400, { error: "invalid JSON body" });
						return;
					}
					try {
						const entry = store.create(store.resolveManagedKey(body));
						writeJson(res, 201, { host: store.summarizePanel(entry) });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method !== "PATCH" && method !== "DELETE") {
					writeJson(res, 405, { error: `method not allowed: ${method}` });
					return;
				}
				const alias = queryParam(url, "alias");
				if (alias === void 0 || alias === "") {
					writeJson(res, 400, { error: "alias query parameter is required" });
					return;
				}
				if (method === "PATCH") {
					const body = await readJsonBody(req);
					if (body === null) {
						writeJson(res, 400, { error: "invalid JSON body" });
						return;
					}
					try {
						const resolved = store.resolveManagedKey(body);
						const entry = store.update(alias, resolved);
						const patch = resolved;
						if ([
							"host",
							"port",
							"user",
							"auth",
							"proxyJump",
							"proxyCommand",
							"forwardAgent"
						].some((key) => patch[key] !== void 0)) engine.dropAlias(alias);
						writeJson(res, 200, { host: store.summarizePanel(entry) });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method === "DELETE") {
					try {
						engine.dropAlias(alias);
						store.delete(alias);
						writeJson(res, 200, { ok: true });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				writeJson(res, 405, { error: `method not allowed: ${method}` });
			}
		},
		{
			kind: "exact",
			path: SSH_API.keys,
			handler: async (req, res) => {
				const method = req.method ?? "GET";
				if (!allowed(req)) {
					writeJson(res, 403, { error: "forbidden: loopback-only" });
					return;
				}
				if (method === "GET") {
					try {
						writeJson(res, 200, { keys: store.listKeys() });
					} catch (error) {
						writeJson(res, 503, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				const url = new URL(req.url ?? "/", "http://localhost");
				if (method === "POST") {
					const body = await readJsonBody(req);
					if (body === null) {
						writeJson(res, 400, { error: "invalid JSON body" });
						return;
					}
					try {
						writeJson(res, 201, { key: store.createKey(body) });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method !== "PATCH" && method !== "DELETE") {
					writeJson(res, 405, { error: `method not allowed: ${method}` });
					return;
				}
				const id = queryParam(url, "id");
				if (id === void 0 || id === "") {
					writeJson(res, 400, { error: "id query parameter is required" });
					return;
				}
				if (method === "DELETE") {
					try {
						store.deleteKey(id);
						writeJson(res, 200, { ok: true });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				const body = await readJsonBody(req);
				if (body === null) {
					writeJson(res, 400, { error: "invalid JSON body" });
					return;
				}
				try {
					writeJson(res, 200, { key: store.updateKey(id, body) });
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.knownHosts,
			handler: async (req, res) => {
				const method = req.method ?? "GET";
				if (!allowed(req)) {
					writeJson(res, 403, { error: "forbidden: loopback-only" });
					return;
				}
				const url = new URL(req.url ?? "/", "http://localhost");
				if (method === "GET") {
					try {
						writeJson(res, 200, { knownHosts: engine.knownHosts.list() });
					} catch (error) {
						writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method === "POST") {
					const body = await readJsonBody(req, { objectOnly: true });
					if (body === null) {
						writeJson(res, 400, { error: "invalid JSON body" });
						return;
					}
					const action = typeof body.action === "string" ? body.action : void 0;
					const hostKey = typeof body.hostKey === "string" ? body.hostKey.trim() : "";
					const host = typeof body.host === "string" ? body.host.trim() : "";
					const port = typeof body.port === "number" ? body.port : void 0;
					const keyType = typeof body.keyType === "string" ? body.keyType : void 0;
					const fingerprint = typeof body.fingerprint === "string" ? body.fingerprint.trim() : "";
					try {
						if (action === "approve" || hostKey !== "" && host === "") {
							if (hostKey === "") {
								writeJson(res, 400, { error: "hostKey is required for approve" });
								return;
							}
							writeJson(res, 200, { entry: engine.knownHosts.approve(hostKey, fingerprint !== "" ? fingerprint : void 0) });
							return;
						}
						if (host === "" || fingerprint === "") {
							writeJson(res, 400, { error: "host and fingerprint are required" });
							return;
						}
						writeJson(res, 200, { entry: engine.knownHosts.trust({
							host,
							...port !== void 0 ? { port } : {},
							...keyType !== void 0 ? { keyType } : {},
							fingerprint,
							source: "manual"
						}) });
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (method === "DELETE") {
					let hostKey = queryParam(url, "hostKey")?.trim() ?? "";
					if (hostKey === "") {
						const host = queryParam(url, "host")?.trim() ?? "";
						if (host !== "") {
							const portRaw = queryParam(url, "port");
							const port = portRaw !== void 0 ? Number.parseInt(portRaw, 10) : 22;
							if (!Number.isInteger(port) || port < 1 || port > 65535) {
								writeJson(res, 400, { error: "invalid port query parameter" });
								return;
							}
							hostKey = formatHostKey(host, port);
						}
					}
					if (hostKey === "") {
						writeJson(res, 400, { error: "hostKey (or host) query parameter is required" });
						return;
					}
					try {
						writeJson(res, 200, {
							ok: true,
							removed: engine.knownHosts.remove(hostKey)
						});
					} catch (error) {
						writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				writeJson(res, 405, { error: `method not allowed: ${method}` });
			}
		},
		{
			kind: "exact",
			path: SSH_API.importSshConfig,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				try {
					writeJson(res, 200, { result: store.importFromSshConfig() });
				} catch (error) {
					writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.test,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				const body = await readJsonBody(req);
				const alias = typeof body?.alias === "string" ? body.alias : "";
				if (alias === "") {
					writeJson(res, 400, { error: "alias is required" });
					return;
				}
				try {
					writeJson(res, 200, { result: await engine.test(alias) });
				} catch (error) {
					writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.exec,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				const body = await readJsonBody(req);
				const alias = typeof body?.alias === "string" ? body.alias : "";
				const command = typeof body?.command === "string" ? body.command : "";
				if (alias === "" || command === "") {
					writeJson(res, 400, { error: "alias and command are required" });
					return;
				}
				const timeoutMs = typeof body?.timeoutMs === "number" ? body.timeoutMs : void 0;
				try {
					writeJson(res, 200, { result: await engine.exec(alias, command, timeoutMs) });
				} catch (error) {
					writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.cluster,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				const body = await readJsonBody(req);
				const command = typeof body?.command === "string" ? body.command : "";
				if (command === "") {
					writeJson(res, 400, { error: "command is required" });
					return;
				}
				const aliases = Array.isArray(body?.aliases) ? body.aliases.filter((x) => typeof x === "string") : void 0;
				const tags = Array.isArray(body?.tags) ? body.tags.filter((x) => typeof x === "string") : void 0;
				const environment = typeof body?.environment === "string" ? body.environment : void 0;
				const timeoutMs = typeof body?.timeoutMs === "number" ? body.timeoutMs : void 0;
				const maxWorkers = typeof body?.maxWorkers === "number" ? body.maxWorkers : void 0;
				if (!hasClusterSelector({
					aliases,
					environment,
					tags
				})) {
					writeJson(res, 400, { error: "ssh_cluster requires aliases, environment, or tags to limit the target set" });
					return;
				}
				try {
					writeJson(res, 200, { results: await engine.cluster({
						command,
						aliases,
						environment,
						tags,
						timeoutMs,
						maxWorkers
					}) });
				} catch (error) {
					writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.ls,
			handler: async (req, res) => {
				if (!guard(req, res, "GET")) return;
				const url = new URL(req.url ?? "/", "http://localhost");
				const alias = queryParam(url, "alias");
				const path = queryParam(url, "path") ?? "/";
				if (alias === void 0 || alias === "") {
					writeJson(res, 400, { error: "alias query parameter is required" });
					return;
				}
				try {
					writeJson(res, 200, { entries: await engine.ls(alias, path) });
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.tunnel,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				const body = await readJsonBody(req);
				const action = typeof body?.action === "string" ? body.action : "";
				if (action === "list") {
					writeJson(res, 200, { tunnels: engine.listTunnels() });
					return;
				}
				if (action === "start") {
					const alias = typeof body?.alias === "string" ? body.alias : "";
					const remotePort = typeof body?.remotePort === "number" ? body.remotePort : void 0;
					if (alias === "" || remotePort === void 0) {
						writeJson(res, 400, { error: "alias and remotePort are required" });
						return;
					}
					try {
						writeJson(res, 200, { tunnel: await engine.startTunnel(alias, {
							remotePort,
							remoteHost: typeof body?.remoteHost === "string" && body.remoteHost !== "" ? body.remoteHost : void 0,
							localPort: typeof body?.localPort === "number" ? body.localPort : void 0
						}) });
					} catch (error) {
						writeJson(res, 500, { error: error instanceof Error ? error.message : String(error) });
					}
					return;
				}
				if (action === "stop") {
					const id = typeof body?.tunnelId === "string" ? body.tunnelId : "";
					if (id === "") {
						writeJson(res, 400, { error: "tunnelId is required" });
						return;
					}
					writeJson(res, 200, { ok: engine.stopTunnel(id) });
					return;
				}
				if (action === "stop-all") {
					const alias = typeof body?.alias === "string" ? body.alias : void 0;
					writeJson(res, 200, { stopped: engine.stopAllTunnels(alias === "" ? void 0 : alias) });
					return;
				}
				writeJson(res, 400, { error: `unknown action '${action}'` });
			}
		},
		{
			kind: "exact",
			path: SSH_API.upload,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				const url = new URL(req.url ?? "/", "http://localhost");
				const alias = queryParam(url, "alias");
				const remotePath = queryParam(url, "remotePath");
				if (alias === void 0 || remotePath === void 0) {
					writeJson(res, 400, { error: "alias and remotePath query parameters are required" });
					return;
				}
				const declared = Number(req.headers["content-length"]);
				if (Number.isFinite(declared) && declared > maxUploadBytes) {
					writeJson(res, 413, { error: "upload body too large" });
					return;
				}
				res.writeHead(200, {
					"content-type": "application/x-ndjson; charset=utf-8",
					"cache-control": "no-cache",
					"referrer-policy": "no-referrer"
				});
				const emit = (line) => {
					try {
						res.write(JSON.stringify(line) + "\n");
					} catch {}
				};
				mkdirSync(staging, {
					recursive: true,
					mode: 448
				});
				const tmp = join(staging, `upload-${randomBytes(6).toString("hex")}`);
				const sink = createWriteStream(tmp, { mode: 384 });
				let settled = false;
				const cleanup = () => {
					unlink(tmp).catch(() => void 0).finally(() => {
						try {
							res.end();
						} catch {}
					});
				};
				const fail = (error) => {
					if (settled) return;
					settled = true;
					emit({
						type: "result",
						ok: false,
						error: error instanceof Error ? error.message : String(error)
					});
					if (sink.destroyed) cleanup();
					else {
						sink.once("close", cleanup);
						try {
							sink.destroy();
						} catch {
							cleanup();
						}
					}
				};
				const done = () => {
					if (settled) return;
					settled = true;
					try {
						res.end();
					} catch {}
				};
				sink.on("error", (error) => fail(error));
				req.on("error", (error) => fail(error));
				req.on("aborted", () => fail("upload aborted by the client"));
				res.on("error", () => fail("response stream closed"));
				res.on("close", () => {
					if (!res.writableEnded) fail("connection closed");
				});
				let received = 0;
				let capped = false;
				req.on("data", (chunk) => {
					received += chunk.byteLength;
					if (received > maxUploadBytes && !capped) {
						capped = true;
						fail("upload body too large");
						res.on("finish", () => {
							try {
								req.destroy();
							} catch {}
						});
						req.resume();
					}
				});
				req.pipe(sink);
				sink.on("finish", async () => {
					if (settled) return;
					emit({
						type: "progress",
						progress: {
							phase: "connecting",
							file: remotePath,
							transferred: 0,
							total: 0,
							percent: 0
						}
					});
					try {
						const outcome = await engine.upload(alias, tmp, remotePath, false, (progress) => emit({
							type: "progress",
							progress
						}));
						emit({
							type: "result",
							ok: true,
							transferredBytes: outcome.bytes
						});
					} catch (error) {
						emit({
							type: "result",
							ok: false,
							error: error instanceof Error ? error.message : String(error)
						});
					} finally {
						await unlink(tmp).catch(() => void 0);
						done();
					}
				});
			}
		},
		{
			kind: "exact",
			path: SSH_API.download,
			handler: async (req, res) => {
				if (!guard(req, res, "GET")) return;
				const url = new URL(req.url ?? "/", "http://localhost");
				const alias = queryParam(url, "alias");
				const remotePath = queryParam(url, "remotePath");
				if (alias === void 0 || remotePath === void 0) {
					writeJson(res, 400, { error: "alias and remotePath query parameters are required" });
					return;
				}
				const tmp = join(staging, `download-${randomBytes(6).toString("hex")}`);
				try {
					mkdirSync(staging, {
						recursive: true,
						mode: 448
					});
					closeSync(openSync(tmp, "wx", 384));
					const outcome = await engine.download(alias, remotePath, tmp, void 0, maxDownloadBytes);
					if (outcome.bytes > maxDownloadBytes) {
						writeJson(res, 413, { error: `download exceeds maximum size (${maxDownloadBytes} bytes)` });
						return;
					}
					if (req.destroyed || res.destroyed) return;
					res.writeHead(200, {
						"content-type": "application/octet-stream",
						"content-length": String(outcome.bytes),
						"content-disposition": `attachment; filename="${safeAttachmentFilename(posix.basename(remotePath))}"`,
						"referrer-policy": "no-referrer"
					});
					await new Promise((resolve, reject) => {
						const source = createReadStream(tmp);
						let settled = false;
						const finish = (err) => {
							if (settled) return;
							settled = true;
							res.off("error", onResError);
							res.off("close", onResClose);
							if (err !== void 0) reject(err);
							else resolve();
						};
						const abortSource = (err) => {
							if (settled) return;
							if (source.closed) {
								finish(err);
								return;
							}
							source.once("close", () => {
								finish(err);
							});
							if (!source.destroyed) try {
								source.destroy();
							} catch {
								finish(err);
							}
						};
						const onResError = (err) => {
							abortSource(err);
						};
						const onResClose = () => {
							if (!res.writableEnded) abortSource();
						};
						source.on("error", (err) => {
							abortSource(err);
						});
						source.on("close", () => {
							finish();
						});
						res.on("error", onResError);
						res.on("close", onResClose);
						source.pipe(res);
					});
				} catch (error) {
					if (!res.headersSent) writeJson(res, error?.code === "ERR_DOWNLOAD_TOO_LARGE" ? 413 : 400, { error: error instanceof Error ? error.message : String(error) });
					else res.destroy();
				} finally {
					await unlink(tmp).catch(() => void 0);
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.backupExport,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				res.setHeader("Cache-Control", "no-store");
				try {
					const body = await readJsonBody(req);
					if (body.format === "ssh-config") {
						const text = renderSshConfig(store.list());
						res.writeHead(200, {
							"Content-Type": "text/plain; charset=utf-8",
							"Content-Disposition": "attachment; filename=\"ssh-config\"",
							"Cache-Control": "no-store"
						});
						res.end(text);
						return;
					}
					const backup = buildBackup(store, engine.knownHosts, body);
					const stamp = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
					const suffix = backup.encrypted ? "encrypted" : "meta";
					res.writeHead(200, {
						"Content-Type": "application/json; charset=utf-8",
						"Content-Disposition": `attachment; filename="dsh-ssh-backup-${suffix}-${stamp}.dshssh.json"`,
						"Cache-Control": "no-store"
					});
					res.end(JSON.stringify(backup, null, 2));
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.backupPreview,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				res.setHeader("Cache-Control", "no-store");
				try {
					const body = await readJsonBody(req, { maxBytes: 5 * 1024 * 1024 });
					if (!body || body.backup === void 0) {
						writeJson(res, 400, { error: "backup payload is required" });
						return;
					}
					writeJson(res, 200, previewBackup(store, engine.knownHosts, body.backup, body.passphrase));
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.backupImport,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				res.setHeader("Cache-Control", "no-store");
				try {
					const body = await readJsonBody(req, { maxBytes: 5 * 1024 * 1024 });
					if (!body || body.backup === void 0) {
						writeJson(res, 400, { error: "backup payload is required" });
						return;
					}
					const result = importBackup(store, engine.knownHosts, body.backup, {
						passphrase: body.passphrase,
						strategy: body.strategy,
						overwriteKnownHosts: body.overwriteKnownHosts
					});
					for (const alias of result.affectedAliases) engine.dropAlias(alias);
					writeJson(res, 200, result);
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		},
		{
			kind: "exact",
			path: SSH_API.keyGenerateDeploy,
			handler: async (req, res) => {
				if (!guard(req, res, "POST")) return;
				res.setHeader("Cache-Control", "no-store");
				try {
					const body = await readJsonBody(req);
					const alias = typeof body.alias === "string" ? body.alias.trim() : "";
					if (!alias) {
						writeJson(res, 400, { error: "host alias is required" });
						return;
					}
					if (!store.find(alias)) {
						writeJson(res, 404, { error: `host '${alias}' not found` });
						return;
					}
					const dateTag = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
					const comment = typeof body.comment === "string" && body.comment.trim() !== "" ? body.comment.trim() : `dsh-ssh-${alias}-${dateTag}`;
					const keyName = typeof body.name === "string" && body.name.trim() !== "" ? body.name.trim() : `${alias}-ed25519-${dateTag}`;
					const pair = generateOpenSshEd25519KeyPair(comment);
					const cmd = buildAuthorizedKeysDeployCommand(pair.publicKey);
					const execRes = await engine.exec(alias, cmd, 3e4);
					if (!execRes.success) {
						writeJson(res, 502, { error: `failed to deploy public key to ${alias}: ${execRes.stderr.trim() || execRes.stdout.trim() || `exit code ${execRes.exitCode ?? "unknown"}`}` });
						return;
					}
					const alreadyAuthorized = execRes.stdout.includes("ALREADY_PRESENT");
					const savedKey = store.createKey({
						name: keyName,
						source: "inline",
						privateKey: pair.privateKey,
						note: `Auto-generated & deployed to ${alias} (${pair.fingerprint})`
					});
					let switchedHostAuth = false;
					if (body.switchHostAuth !== false) {
						const resolved = store.resolveManagedKey({
							managedKeyId: savedKey.id,
							auth: { kind: "key" }
						});
						store.update(alias, resolved);
						engine.dropAlias(alias);
						switchedHostAuth = true;
					}
					const filename = `${alias.replace(/[^a-zA-Z0-9._-]/g, "_")}_id_ed25519`;
					writeJson(res, 200, {
						ok: true,
						key: savedKey,
						alias,
						publicKey: pair.publicKey,
						fingerprint: pair.fingerprint,
						privateKey: pair.privateKey,
						filename,
						switchedHostAuth,
						alreadyAuthorized
					});
				} catch (error) {
					writeJson(res, 400, { error: error instanceof Error ? error.message : String(error) });
				}
			}
		}
	];
	const terminalSessions = new TerminalSessionRegistry({ openShell: (alias, size, onKeyboardInteractive) => engine.openShell(alias, size, onKeyboardInteractive) });
	const upgrade = {
		path: SSH_API.terminal,
		handler: (req, socket, head) => {
			if (!allowed(req)) {
				socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
				socket.destroy();
				return;
			}
			const url = new URL(req.url ?? "/", "http://localhost");
			const alias = queryParam(url, "alias");
			const sessionId = queryParam(url, "session");
			if (alias === void 0 && sessionId === void 0) {
				socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
				socket.destroy();
				return;
			}
			const cols = Number.parseInt(queryParam(url, "cols") ?? "80", 10);
			const rows = Number.parseInt(queryParam(url, "rows") ?? "24", 10);
			const size = {
				cols: Number.isFinite(cols) ? cols : 80,
				rows: Number.isFinite(rows) ? rows : 24
			};
			terminalWss.handleUpgrade(req, socket, head, (ws) => {
				if (sessionId !== void 0) {
					if (terminalSessions.attach(ws, sessionId, size)) return;
					const expired = {
						type: "exit",
						code: null,
						error: "terminal session expired"
					};
					try {
						ws.send(JSON.stringify(expired));
					} catch {}
					try {
						ws.close(1e3);
					} catch {}
					return;
				}
				terminalSessions.open(ws, alias, size);
			});
		}
	};
	return {
		routes: routes.map((route) => ({
			...route,
			auth: "anonymous"
		})),
		upgrade: {
			...upgrade,
			auth: "anonymous"
		},
		terminalSessions
	};
}
//#endregion
//#region src/service.ts
/**
* Import-free published contract for sibling plugins. Consumers restate this
* shape and resolve it by service name; terminal (PTY), tunnel, cluster and
* directory-listing capabilities stay outside the face.
* @module @local/dsh-ssh/service
*/
const DSH_SSH_SERVICE = "dshSsh";
function planToolCallGroupCleanup(groups, options = {}) {
	const keep = Math.max(1, Math.floor(options.keepToolCalls ?? 3));
	const minClear = Math.max(0, options.minClearBytes ?? 0);
	if (groups.length <= keep) return [];
	const expired = groups.slice(0, groups.length - keep);
	let expiredBytes = 0;
	for (const group of expired) expiredBytes += group.bytes;
	if (expiredBytes < minClear) return [];
	return expired.map((group) => group.key);
}
function safeLabel(label) {
	const cleaned = label.replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 48);
	return cleaned === "" ? "output" : cleaned;
}
function statSizeSafe(path) {
	try {
		return statSync(path).size;
	} catch {
		return 0;
	}
}
var OverflowStore = class {
	#options;
	#ownsDir;
	#groups = /* @__PURE__ */ new Map();
	#files = /* @__PURE__ */ new Set();
	#dir;
	#seq = 0;
	#disposed = false;
	#onExit;
	constructor(options = {}) {
		this.#options = options;
		this.#ownsDir = options.dir === void 0;
		this.#dir = options.dir;
		this.#onExit = () => {
			this.cleanupSync();
		};
		process.once("exit", this.#onExit);
	}
	get directory() {
		return this.#dir;
	}
	get trackedFileCount() {
		return this.#files.size;
	}
	get trackedGroupCount() {
		return this.#groups.size;
	}
	save(toolCallId, label, content) {
		if (this.#disposed) return void 0;
		if ((typeof content === "string" ? Buffer.byteLength(content, "utf8") : content.byteLength) > (this.#options.maxFileBytes ?? 16777216)) return void 0;
		const file = this.#writeNewFile(label, content);
		if (file === void 0) return void 0;
		this.#track(toolCallId, file);
		this.prune();
		return this.#files.has(file.path) && existsSync(file.path) ? file.path : void 0;
	}
	openSpill(label) {
		if (this.#disposed) return void 0;
		const dir = this.#ensureDir();
		if (dir === void 0) return void 0;
		const filePath = join(dir, safeLabel(this.#options.labelPrefix ?? "dsh-ssh") + "-" + this.#nextSeq() + "-" + randomBytes(6).toString("hex") + "-" + safeLabel(label) + ".log");
		let fd;
		let failed = false;
		let settled = false;
		const closeFd = () => {
			if (fd !== void 0) {
				try {
					closeSync(fd);
				} catch {}
				fd = void 0;
			}
		};
		const removeFile = () => {
			try {
				unlinkSync(filePath);
			} catch {}
			this.#files.delete(filePath);
		};
		return {
			filePath,
			write: (chunk) => {
				if (settled || failed) return false;
				const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
				if (buf.byteLength === 0) return true;
				try {
					if (fd === void 0) {
						fd = openSync(filePath, "wx", 384);
						this.#files.add(filePath);
					}
					writeSync(fd, buf);
					return true;
				} catch {
					failed = true;
					closeFd();
					removeFile();
					return false;
				}
			},
			commit: (toolCallId) => {
				if (settled) return void 0;
				settled = true;
				closeFd();
				if (failed || !this.#files.has(filePath) || this.#disposed) {
					removeFile();
					return;
				}
				const size = statSizeSafe(filePath);
				if (size <= 0 || size > (this.#options.maxFileBytes ?? 16777216)) {
					removeFile();
					return;
				}
				this.#track(toolCallId, {
					path: filePath,
					bytes: size
				});
				this.prune();
				return this.#files.has(filePath) && existsSync(filePath) ? filePath : void 0;
			},
			discard: () => {
				if (settled) return;
				settled = true;
				closeFd();
				removeFile();
			}
		};
	}
	prune(options = {}) {
		const plan = [];
		for (const [key, group] of this.#groups) plan.push({
			key,
			bytes: group.bytes
		});
		const expired = planToolCallGroupCleanup(plan, {
			keepToolCalls: options.keepToolCalls ?? this.#options.keepToolCalls,
			minClearBytes: options.minClearBytes ?? this.#options.minClearBytes
		});
		for (const key of expired) {
			const group = this.#groups.get(key);
			if (group === void 0) continue;
			for (const file of group.files) this.#removeTrackedFile(file.path);
			this.#groups.delete(key);
		}
		return expired;
	}
	dispose() {
		if (this.#disposed) return;
		this.#disposed = true;
		process.removeListener("exit", this.#onExit);
		this.cleanupSync();
	}
	cleanupSync() {
		for (const file of [...this.#files]) this.#removeTrackedFile(file);
		this.#groups.clear();
		if (this.#ownsDir && this.#dir !== void 0) try {
			rmdirSync(this.#dir);
		} catch {}
	}
	#removeTrackedFile(path) {
		try {
			unlinkSync(path);
		} catch {}
		this.#files.delete(path);
	}
	#nextSeq() {
		this.#seq += 1;
		return this.#seq;
	}
	#ensureDir() {
		try {
			if (this.#dir === void 0) {
				this.#dir = mkdtempSync(join(tmpdir(), (this.#options.labelPrefix ?? "dsh-ssh") + "-overflow-"));
				try {
					chmodSync(this.#dir, 448);
				} catch {}
			} else if (!existsSync(this.#dir)) mkdirSync(this.#dir, {
				recursive: true,
				mode: 448
			});
			return this.#dir;
		} catch {
			return;
		}
	}
	#writeNewFile(label, content) {
		const dir = this.#ensureDir();
		if (dir === void 0) return void 0;
		const path = join(dir, safeLabel(this.#options.labelPrefix ?? "dsh-ssh") + "-" + this.#nextSeq() + "-" + randomBytes(6).toString("hex") + "-" + safeLabel(label) + ".log");
		try {
			writeFileSync(path, content, {
				mode: 384,
				flag: "wx"
			});
			this.#files.add(path);
			return {
				path,
				bytes: typeof content === "string" ? Buffer.byteLength(content, "utf8") : content.byteLength
			};
		} catch {
			try {
				unlinkSync(path);
			} catch {}
			return;
		}
	}
	#track(toolCallId, file) {
		const key = toolCallId !== void 0 && toolCallId !== "" ? "call:" + toolCallId : "anon:" + this.#nextSeq();
		const existing = this.#groups.get(key);
		if (existing !== void 0) {
			this.#groups.delete(key);
			existing.files.push(file);
			existing.bytes += file.bytes;
			this.#groups.set(key, existing);
			return;
		}
		this.#groups.set(key, {
			files: [file],
			bytes: file.bytes
		});
	}
};
function tailUtf8(text, maxBytes) {
	const limit = Math.max(0, Math.floor(maxBytes));
	const buf = Buffer.from(text, "utf8");
	if (buf.byteLength <= limit) return text;
	if (limit === 0) return "";
	let tail = buf.subarray(buf.byteLength - limit).toString("utf8");
	if (tail.charCodeAt(0) === 65533) tail = tail.slice(1);
	return tail;
}
function tailBoundUtf8(text, maxBytes) {
	const buf = Buffer.from(text, "utf8");
	const limit = Math.max(0, Math.floor(maxBytes));
	if (buf.byteLength <= limit) return {
		text,
		truncated: false,
		totalBytes: buf.byteLength
	};
	return {
		text: tailUtf8(text, limit),
		truncated: true,
		totalBytes: buf.byteLength
	};
}
//#endregion
//#region src/tools.ts
function text(value) {
	return [{
		type: "text",
		text: value
	}];
}
function normalizeForCompare(target) {
	const normalized = resolve(target);
	return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}
function isPathInside(target, dir) {
	const normTarget = normalizeForCompare(target);
	const normDir = normalizeForCompare(dir);
	if (normTarget === normDir) return true;
	const prefix = normDir.endsWith(sep) ? normDir : normDir + sep;
	return normTarget.startsWith(prefix);
}
function resolveRealOrAncestor(targetPath) {
	const resolved = resolve(targetPath);
	try {
		return realpathSync(resolved);
	} catch {
		const parts = [];
		let current = resolved;
		while (true) {
			const parent = dirname(current);
			if (parent === current) return resolved;
			parts.unshift(basename(current));
			current = parent;
			try {
				return join(realpathSync(current), ...parts);
			} catch {}
		}
	}
}
function getSensitiveDenylist() {
	const home = homedir();
	const list = [
		join(home, ".ssh"),
		join(home, ".dsh"),
		join(home, ".gnupg"),
		join(home, ".aws"),
		join(home, ".kube")
	];
	const dshHome = process.env.DSH_HOME?.trim();
	if (dshHome) list.push(dshHome);
	if (process.platform === "win32") list.push(process.env.SystemRoot ?? process.env.WINDIR ?? "C:\\Windows", process.env.ProgramFiles ?? "C:\\Program Files", process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)", process.env.ProgramData ?? "C:\\ProgramData");
	else list.push("/etc", "/private/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/boot", "/dev", "/proc", "/sys", "/root", "/var/run", "/private/var/run", "/System", "/Library");
	return list.map(resolveRealOrAncestor);
}
/**
* Validates a local file path for ssh_upload / ssh_download:
* 1. Must be a non-empty absolute path without null bytes or UNC/device prefixes.
* 2. Always blocks sensitive credential/config dirs (~/.ssh, ~/.dsh, $DSH_HOME, system dirs).
* 3. Enforces configured localTransferRoots when non-empty, or default safe boundaries (home, tmp, cwd).
*/
function validateLocalTransferPath(localPath, allowedRoots) {
	if (typeof localPath !== "string" || localPath.trim() === "" || localPath.includes("\0")) throw new Error("localPath must be a valid non-empty path");
	if (process.platform === "win32" && localPath.startsWith("\\\\")) throw new Error(`localPath '${localPath}' is blocked: UNC/device paths are not allowed`);
	if (!isAbsolute(localPath)) throw new Error(`localPath '${localPath}' must be an absolute path`);
	const realTarget = resolveRealOrAncestor(localPath);
	for (const denied of getSensitiveDenylist()) if (isPathInside(realTarget, denied)) throw new Error(`localPath '${localPath}' is blocked: access to sensitive or system directory is denied`);
	const roots = (allowedRoots ?? []).map((r) => r.trim()).filter(Boolean);
	if (roots.length > 0) {
		if (!roots.map(resolveRealOrAncestor).some((root) => isPathInside(realTarget, root))) throw new Error(`localPath '${localPath}' is outside configured localTransferRoots`);
	} else if (![
		homedir(),
		tmpdir(),
		process.cwd()
	].map(resolveRealOrAncestor).some((root) => isPathInside(realTarget, root))) throw new Error(`localPath '${localPath}' is outside default allowed transfer directories`);
	return realTarget;
}
/**
* Redacts common secret patterns (private key blocks, bearer/basic tokens,
* API key prefixes, URL credentials, and *_KEY/*_SECRET/*_PASSWORD env assignments).
*/
function redactSecrets(input) {
	if (!input) return input;
	let out = input;
	out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]");
	out = out.replace(/\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, "$1[REDACTED]");
	out = out.replace(/\b(Basic\s+)[A-Za-z0-9+/]+=*/gi, "$1[REDACTED]");
	out = out.replace(/\b(gh[pousr]_[A-Za-z0-9_]{16,})\b/g, "[REDACTED_TOKEN]");
	out = out.replace(/\b(sk-[A-Za-z0-9\-_]{16,})\b/g, "[REDACTED_KEY]");
	out = out.replace(/\b(AKIA[0-9A-Z]{16})\b/g, "[REDACTED_AWS_KEY]");
	out = out.replace(/\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b/g, "[REDACTED_TOKEN]");
	out = out.replace(/\b(https?|ssh|ftp|postgres|postgresql|mysql|redis|mongodb):\/\/([^:\s/@]+):([^@\s/]+)@/gi, "$1://$2:[REDACTED]@");
	out = out.replace(/\b([A-Za-z0-9_]*(?:_KEY|_SECRET|_PASSWORD|_PASSWD|_TOKEN|_CREDENTIAL))\s*([=:])\s*(?!\[REDACTED\])('[^']*'|"[^"]*"|[^\s\r\n,;]+)/gi, "$1$2[REDACTED]");
	return out;
}
function toAgentHostRow(host) {
	const { proxyCommand, ...rest } = host;
	return {
		...rest,
		proxyCommandConfigured: proxyCommand !== void 0
	};
}
function renderHosts(hosts) {
	if (hosts.length === 0) return "no hosts configured";
	return [
		"alias | host | port | user | auth | proxy | forward | environment | tags | description",
		"--- | --- | --- | --- | --- | --- | --- | --- | --- | ---",
		...hosts.map((host) => [
			host.alias,
			host.host,
			String(host.port),
			host.user,
			host.auth,
			host.proxyJump.length > 0 ? "jump:" + host.proxyJump.join(",") : host.proxyCommandConfigured ? "proxy-command" : "-",
			host.forwardAgent ? "yes" : "-",
			host.environment ?? "-",
			host.tags.length > 0 ? host.tags.join(",") : "-",
			host.description ?? ""
		].join(" | "))
	].join("\n");
}
const SSH_EXEC_INLINE_MAX_BYTES = 64 * 1024;
function inlineBudgetOf(options) {
	const value = options?.maxInlineBytes ?? 65536;
	return Number.isFinite(value) ? Math.max(64, Math.floor(value)) : SSH_EXEC_INLINE_MAX_BYTES;
}
function toolCallIdOf(exec) {
	const id = exec?.callId;
	return typeof id === "string" && id !== "" ? id : void 0;
}
function storeFor(holder, options) {
	if (options?.overflowStore !== void 0) return options.overflowStore;
	holder.current ??= new OverflowStore({ labelPrefix: "dsh-ssh" });
	return holder.current;
}
function renderExec(result) {
	const parts = [result.timedOut ? "[timed out]" : `[exit code: ${result.exitCode ?? "null"}]`];
	if (result.stdout !== "") parts.push("stdout:\n" + result.stdout);
	if (result.stderr !== "") parts.push("stderr:\n" + result.stderr);
	if (result.truncated === true) parts.push(result.overflowPath !== void 0 ? `[output truncated; full captured output saved on the DSH host: ${result.overflowPath}]` : "[output truncated; overflow file unavailable]");
	if (result.error !== void 0) parts.push("error: " + result.error);
	parts.push(`duration: ${result.durationMs} ms`);
	return parts.join("\n");
}
function renderCluster(results) {
	if (results.length === 0) return "no hosts matched";
	return results.map((result) => {
		const status = result.ok ? "ok" : result.timedOut === true ? "timed out" : "failed";
		const tail = result.error !== void 0 ? " (" + result.error + ")" : "";
		const pointer = result.overflowPath !== void 0 ? ` (full captured output on DSH host: ${result.overflowPath})` : result.truncated === true ? " (output truncated; overflow file unavailable)" : "";
		return `${result.alias}: ${status} [exit code: ${result.exitCode ?? "null"}]${tail}${pointer}`;
	}).join("\n");
}
const TUNNEL_OUTPUT_SCHEMA = {
	type: "object",
	additionalProperties: false,
	properties: {
		id: {
			type: "string",
			required: true
		},
		alias: {
			type: "string",
			required: true
		},
		localPort: {
			type: "integer",
			required: true
		},
		remoteHost: {
			type: "string",
			required: true
		},
		remotePort: {
			type: "integer",
			required: true
		},
		state: {
			type: "string",
			enum: [
				"forwarding",
				"connecting",
				"failed"
			],
			required: true
		},
		error: { type: "string" },
		startedAt: {
			type: "integer",
			required: true
		}
	}
};
function renderTunnel(tunnel) {
	return `${tunnel.id} ${tunnel.alias} 127.0.0.1:${tunnel.localPort} -> ${tunnel.remoteHost}:${tunnel.remotePort} [${tunnel.state}]`;
}
function sshListTool(engine) {
	return defineTool({
		name: "ssh_list",
		host: "independent",
		description: "List configured SSH hosts (alias, host, user, auth, agent forwarding, environment, tags, description). Use ssh_exec etc. with the alias.",
		parameters: { query: {
			type: "string",
			description: "Optional fuzzy match against alias, description, host, and tags."
		} },
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: { hosts: {
					type: "array",
					required: true,
					items: {
						type: "object",
						additionalProperties: false,
						properties: {
							alias: {
								type: "string",
								required: true
							},
							host: {
								type: "string",
								required: true
							},
							port: {
								type: "integer",
								required: true
							},
							user: {
								type: "string",
								required: true
							},
							auth: {
								type: "string",
								enum: [
									"key",
									"password",
									"agent"
								],
								required: true
							},
							keyReady: {
								type: "boolean",
								required: true
							},
							proxyJump: {
								type: "array",
								items: { type: "string" },
								required: true
							},
							proxyCommandConfigured: {
								type: "boolean",
								required: true
							},
							forwardAgent: {
								type: "boolean",
								required: true
							},
							description: { type: "string" },
							environment: { type: "string" },
							tags: {
								type: "array",
								items: { type: "string" },
								required: true
							},
							location: { type: "string" },
							createdAt: {
								type: "integer",
								required: true
							},
							updatedAt: {
								type: "integer",
								required: true
							}
						}
					}
				} }
			},
			render: (_args, value) => text(renderHosts(value.hosts ?? []))
		},
		isConcurrencySafe: () => true,
		async execute(args) {
			return { hosts: engine.list(args.query).map(toAgentHostRow) };
		}
	});
}
function sshExecTool(engine, options) {
	const holder = {};
	const maxInlineBytes = inlineBudgetOf(options);
	return defineTool({
		name: "ssh_exec",
		host: "explicit",
		description: "Execute a shell command on a REMOTE SSH host by alias; the command runs on the remote host, never on this machine. For commands on this machine, use the local bash tool. Prefer combining independent read-only queries into one command. Long output is tail-truncated for the model with full captured output saved to overflowPath on the DSH host.",
		parameters: {
			alias: {
				type: "string",
				required: true,
				description: "Host alias from ssh_list."
			},
			command: {
				type: "string",
				required: true,
				description: "The shell command to run remotely."
			},
			timeoutMs: {
				type: "integer",
				description: "Remote command execution timeout in milliseconds (default 60000); it starts after the connection is ready. The connection and authentication ceiling is the dsh-ssh connectTimeoutMs setting, not this argument."
			}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					success: {
						type: "boolean",
						required: true
					},
					exitCode: {
						oneOf: [{ type: "integer" }, { type: "null" }],
						required: true
					},
					timedOut: {
						type: "boolean",
						required: true
					},
					stdout: {
						type: "string",
						required: true
					},
					stderr: {
						type: "string",
						required: true
					},
					durationMs: {
						type: "integer",
						required: true
					},
					truncated: { type: "boolean" },
					overflowPath: { type: "string" },
					error: { type: "string" }
				}
			},
			render: (_args, value) => text(renderExec(value))
		},
		async execute(args, exec) {
			const redact = options?.shouldRedact ? options.shouldRedact() : true;
			try {
				const rawResult = await engine.exec(args.alias, args.command, args.timeoutMs, exec.signal);
				const result = redact ? {
					...rawResult,
					stdout: redactSecrets(rawResult.stdout),
					stderr: redactSecrets(rawResult.stderr),
					...rawResult.error !== void 0 ? { error: redactSecrets(rawResult.error) } : {}
				} : rawResult;
				const stdout = tailBoundUtf8(result.stdout, maxInlineBytes);
				const stderr = tailBoundUtf8(result.stderr, maxInlineBytes);
				if (!stdout.truncated && !stderr.truncated && result.truncated !== true) return result;
				const full = (result.truncated === true ? "[engine byte cap also reached; file holds all engine-captured bytes]\n" : "") + "--- stdout ---\n" + result.stdout + "\n--- stderr ---\n" + result.stderr + "\n";
				const overflowPath = storeFor(holder, options).save(toolCallIdOf(exec), "ssh-exec-" + args.alias, full);
				return {
					...result,
					stdout: stdout.text,
					stderr: stderr.text,
					truncated: true,
					...overflowPath !== void 0 ? { overflowPath } : {}
				};
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				return {
					success: false,
					exitCode: null,
					timedOut: false,
					stdout: "",
					stderr: "",
					durationMs: 0,
					error: redact ? redactSecrets(message) : message
				};
			}
		}
	});
}
function sshUploadTool(engine, options) {
	return defineTool({
		name: "ssh_upload",
		description: "Transfer a file FROM this machine (the dsh host) TO a remote SSH host. Use this only when the file must be copied to the remote host. Files that stay on this machine are handled with the local file tools (read / write / edit), not ssh_upload.",
		parameters: {
			alias: {
				type: "string",
				required: true,
				description: "Host alias from ssh_list."
			},
			localPath: {
				type: "string",
				required: true,
				description: "Absolute path of the source file on THIS machine (the dsh host) — not a path on the remote host."
			},
			remotePath: {
				type: "string",
				required: true,
				description: "Absolute destination path on the remote SSH host (parent dirs are created)."
			}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					ok: {
						type: "boolean",
						required: true
					},
					transferredBytes: { type: "integer" },
					files: { type: "integer" },
					error: { type: "string" }
				}
			},
			render: (_args, value) => text(value.ok ? `uploaded ${value.files ?? 1} file(s), ${value.transferredBytes ?? 0} bytes` : `upload failed: ${value.error ?? "unknown error"}`)
		},
		async execute(args) {
			try {
				const safeLocalPath = validateLocalTransferPath(args.localPath, options?.getAllowedRoots?.());
				const outcome = await engine.upload(args.alias, safeLocalPath, args.remotePath, false);
				return {
					ok: true,
					transferredBytes: outcome.bytes,
					files: outcome.files
				};
			} catch (error) {
				return {
					ok: false,
					error: error instanceof Error ? error.message : String(error)
				};
			}
		}
	});
}
function sshDownloadTool(engine, options) {
	return defineTool({
		name: "ssh_download",
		description: "Copy a remote FILE from a configured SSH host to this machine (the dsh host). Use this only when the source is on the remote host; files already on this machine are read with the local file tools (read / write / edit), not ssh_download. Directory download is not supported — download files individually.",
		parameters: {
			alias: {
				type: "string",
				required: true,
				description: "Host alias from ssh_list."
			},
			remotePath: {
				type: "string",
				required: true,
				description: "Absolute path of the source file on the remote SSH host."
			},
			localPath: {
				type: "string",
				required: true,
				description: "Absolute destination path on THIS machine (the dsh host)."
			}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					ok: {
						type: "boolean",
						required: true
					},
					bytes: { type: "integer" },
					error: { type: "string" }
				}
			},
			render: (_args, value) => text(value.ok ? `downloaded ${value.bytes ?? 0} bytes` : `download failed: ${value.error ?? "unknown error"}`)
		},
		async execute(args) {
			try {
				const safeLocalPath = validateLocalTransferPath(args.localPath, options?.getAllowedRoots?.());
				return {
					ok: true,
					bytes: (await engine.download(args.alias, args.remotePath, safeLocalPath)).bytes
				};
			} catch (error) {
				return {
					ok: false,
					error: error instanceof Error ? error.message : String(error)
				};
			}
		}
	});
}
function sshTunnelTool(engine) {
	return defineTool({
		name: "ssh_tunnel",
		description: "Manage local port-forward tunnels to a configured SSH host. Start a tunnel to reach a remote internal service (database, web UI, API) through 127.0.0.1 on this machine.",
		parameters: {
			action: {
				type: "string",
				required: true,
				enum: [
					"start",
					"list",
					"stop",
					"stop-all"
				],
				description: "start / list / stop / stop-all."
			},
			alias: {
				type: "string",
				description: "Host alias (required for start, optional for stop-all)."
			},
			remotePort: {
				type: "integer",
				description: "Port on the remote side (required for start)."
			},
			remoteHost: {
				type: "string",
				description: "Remote host to forward to (default 127.0.0.1 — the server itself)."
			},
			localPort: {
				type: "integer",
				description: "Local listening port (default: auto-assigned)."
			},
			tunnelId: {
				type: "string",
				description: "Tunnel id (required for stop)."
			}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					ok: {
						type: "boolean",
						required: true
					},
					tunnel: TUNNEL_OUTPUT_SCHEMA,
					tunnels: {
						type: "array",
						items: TUNNEL_OUTPUT_SCHEMA
					},
					stopped: { type: "integer" },
					error: { type: "string" }
				}
			},
			render: (_args, value) => {
				if (value.error !== void 0) return text(`tunnel error: ${value.error}`);
				if (value.tunnel !== void 0) {
					if (value.tunnel.state === "failed") return text(`tunnel failed: ${value.tunnel.error ?? "unknown error"}`);
					return text(`tunnel started: ${renderTunnel(value.tunnel)}`);
				}
				if (value.tunnels !== void 0) return text(value.tunnels.length === 0 ? "no active tunnels" : value.tunnels.map(renderTunnel).join("\n"));
				return text(`stopped ${value.stopped ?? 0} tunnel(s)`);
			}
		},
		async execute(args) {
			if (args.action === "list") return {
				ok: true,
				tunnels: engine.listTunnels()
			};
			if (args.action === "start") {
				if (args.alias === void 0 || args.remotePort === void 0) throw new Error("alias and remotePort are required for start");
				try {
					const tunnel = await engine.startTunnel(args.alias, {
						remotePort: args.remotePort,
						remoteHost: args.remoteHost,
						localPort: args.localPort
					});
					return {
						ok: tunnel.state !== "failed",
						tunnel
					};
				} catch (error) {
					return {
						ok: false,
						tunnel: {
							id: "",
							alias: args.alias,
							localPort: 0,
							remoteHost: args.remoteHost ?? "127.0.0.1",
							remotePort: args.remotePort,
							state: "failed",
							error: error instanceof Error ? error.message : String(error),
							startedAt: Date.now()
						}
					};
				}
			}
			if (args.action === "stop") {
				if (args.tunnelId === void 0) throw new Error("tunnelId is required for stop");
				return engine.stopTunnel(args.tunnelId) ? {
					ok: true,
					stopped: 1
				} : {
					ok: false,
					stopped: 0,
					error: `tunnel '${args.tunnelId}' not found`
				};
			}
			if (args.action === "stop-all") return {
				ok: true,
				stopped: engine.stopAllTunnels(args.alias)
			};
			throw new Error(`unknown action '${String(args.action)}'`);
		}
	});
}
function sshClusterTool(engine, options) {
	const holder = {};
	const maxInlineBytes = inlineBudgetOf(options);
	return defineTool({
		name: "ssh_cluster",
		host: "explicit",
		description: "Run one command concurrently across selected SSH hosts; at least one aliases, environment, or tags filter is required.",
		parameters: {
			command: {
				type: "string",
				required: true,
				description: "The shell command to run on every matched host."
			},
			aliases: {
				type: "array",
				items: { type: "string" },
				description: "Optional alias filter; at least one of aliases, environment, or tags is required."
			},
			environment: {
				type: "string",
				description: "Optional environment filter; at least one selector is required."
			},
			tags: {
				type: "array",
				items: { type: "string" },
				description: "Optional ALL-tags filter; at least one selector is required."
			},
			timeoutMs: {
				type: "integer",
				description: "Per-host command execution timeout in milliseconds (default 60000); it does not extend the connection and authentication ceiling (the dsh-ssh connectTimeoutMs setting)."
			},
			maxWorkers: {
				type: "integer",
				description: "Concurrency cap (default 8)."
			}
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: { results: {
					type: "array",
					required: true,
					items: {
						type: "object",
						additionalProperties: false,
						properties: {
							alias: {
								type: "string",
								required: true
							},
							ok: {
								type: "boolean",
								required: true
							},
							exitCode: { oneOf: [{ type: "integer" }, { type: "null" }] },
							timedOut: { type: "boolean" },
							stdout: { type: "string" },
							stderr: { type: "string" },
							durationMs: { type: "integer" },
							error: { type: "string" },
							truncated: { type: "boolean" },
							overflowPath: { type: "string" }
						}
					}
				} }
			},
			render: (_args, value) => text(renderCluster(value.results ?? []))
		},
		async execute(args, exec) {
			if (!hasClusterSelector(args)) throw new Error("ssh_cluster requires aliases, environment, or tags to limit the target set");
			const redact = options?.shouldRedact ? options.shouldRedact() : true;
			const raw = await engine.cluster({
				...args,
				signal: exec.signal
			});
			const toolCallId = toolCallIdOf(exec);
			const storeHolder = holder;
			return { results: raw.map((rawEntry) => {
				const entry = redact ? {
					...rawEntry,
					...rawEntry.stdout !== void 0 ? { stdout: redactSecrets(rawEntry.stdout) } : {},
					...rawEntry.stderr !== void 0 ? { stderr: redactSecrets(rawEntry.stderr) } : {},
					...rawEntry.error !== void 0 ? { error: redactSecrets(rawEntry.error) } : {}
				} : rawEntry;
				const stdout = entry.stdout !== void 0 ? tailBoundUtf8(entry.stdout, maxInlineBytes) : void 0;
				const stderr = entry.stderr !== void 0 ? tailBoundUtf8(entry.stderr, maxInlineBytes) : void 0;
				if (!(stdout?.truncated === true || stderr?.truncated === true || entry.truncated === true)) return entry;
				const full = "alias: " + entry.alias + "\n--- stdout ---\n" + (entry.stdout ?? "") + "\n--- stderr ---\n" + (entry.stderr ?? "") + "\n";
				const overflowPath = storeFor(storeHolder, options).save(toolCallId, "ssh-cluster-" + entry.alias, full);
				return {
					...entry,
					...stdout !== void 0 ? { stdout: stdout.text } : {},
					...stderr !== void 0 ? { stderr: stderr.text } : {},
					truncated: true,
					...overflowPath !== void 0 ? { overflowPath } : {}
				};
			}) };
		}
	});
}
//#endregion
//#region src/mount-once.ts
/**
* Keeps one live mount per package while preserving a mount refused during an overlapping reload.
* A refused live fiber waits for the holder and replays unless its own fiber disposes first.
* MOUNTED is a cross-repository Set contract; WAITERS is additive and tolerates foreign MOUNTED values.
* Global symbols let npm and linked copies share one verdict.
*/
/** Cross-repository contract: package names currently mounted; the value must remain a Set. */
const MOUNTED = Symbol.for("dsh-web.mounted-plugins");
/** Additive key for mounts waiting on a live holder. */
const WAITERS = Symbol.for("dsh-web.mounted-plugins.waiters");
/**
* Repairs a foreign MOUNTED value to a Set so an incompatible build cannot break every family mount.
*/
function mountedSet() {
	const registry = globalThis;
	const existing = registry[MOUNTED];
	if (existing instanceof Set) return existing;
	const created = /* @__PURE__ */ new Set();
	registry[MOUNTED] = created;
	return created;
}
function mountWaiters() {
	const registry = globalThis;
	return registry[WAITERS] ??= /* @__PURE__ */ new Map();
}
/** Wraps apply so one package name is live at a time; refused mounts wait for release unless their fiber disposes first. */
function mountOnce(packageName, fn) {
	const mount = (...args) => {
		const mounted = mountedSet();
		const ctx = args[0];
		if (mounted.has(packageName)) {
			const waiters = mountWaiters();
			const queue = waiters.get(packageName) ?? [];
			let alive = true;
			const pending = { run: () => {
				if (alive) mount(...args);
			} };
			queue.push(pending);
			waiters.set(packageName, queue);
			ctx?.effect?.(() => () => {
				alive = false;
				const index = queue.indexOf(pending);
				if (index >= 0) queue.splice(index, 1);
			});
			if (!alive) {
				const index = queue.indexOf(pending);
				if (index >= 0) queue.splice(index, 1);
			}
			return;
		}
		mounted.add(packageName);
		let released = false;
		const release = () => {
			if (released) return;
			released = true;
			mounted.delete(packageName);
			const waiters = mountWaiters();
			const queue = waiters.get(packageName);
			if (queue === void 0) return;
			waiters.delete(packageName);
			for (const waiter of queue.splice(0)) queueMicrotask(() => {
				try {
					waiter.run();
				} catch {}
			});
		};
		try {
			ctx?.effect?.(() => release);
			return fn(...args);
		} catch (error) {
			release();
			throw error;
		}
	};
	return mount;
}
//#endregion
//#region src/tool-surface.ts
/**
* Shares prompt placement and visibility conventions for model-facing tools.
* Tools register globally so scope restriction masks can withhold them; guidance renders only while a described tool remains visible.
* Structural types avoid forcing every package onto the same SDK services.
*/
/** Family prompt band between the deployment persona and PLAN_POLICY; shared ownership prevents accidental ties. */
const PLUGIN_TOOL_SECTION_ORDERS = {
	ssh: 150,
	"task-board": 200,
	agents: 220
};
/**
* Renders guidance only while at least one described tool is visible.
* PTC exposes only run_code to scoped lookup, so an active run_code falls back to the unscoped registry.
* A failed lookup keeps the guidance because stale text is recoverable; text for a removed tool is not.
*/
function visibleToolText(tools, toolNames, text) {
	if (tools === void 0) return () => text;
	return (context) => {
		for (const name of toolNames) try {
			if (tools.get(name, context.scope) !== void 0) return text;
		} catch {
			return text;
		}
		if (context.scope !== void 0 && toolNames.length > 0) try {
			if (tools.get("run_code", context.scope) !== void 0) {
				for (const name of toolNames) if (tools.get(name) !== void 0) return text;
			}
		} catch {
			return text;
		}
		return "";
	};
}
//#endregion
//#region src/index.ts
const name = "ssh";
const inject = [
	"webServer",
	"tools",
	"systemPrompt"
];
/**
* The Host derives this entry's settings form from this schema. Every field is
* volatile so edits reach the running instance without a remount.
*/
const Config = z.object({
	announceToAgent: z.boolean().default(false).volatile(),
	enabled: z.boolean().default(true).volatile(),
	terminalFontFamily: z.string().default("").volatile(),
	connectTimeoutMs: z.number().step(1).min(1e3).max(6e5).default(DEFAULT_CONNECT_TIMEOUT_MS).volatile().description("TCP connect, SSH key exchange and user authentication timeout in milliseconds; raise it for hosts whose authentication is slow."),
	allowProxyCommand: z.boolean().default(false).volatile().description("Allow executing ProxyCommand shell commands configured on hosts; disabled by default for security."),
	trustHostConnection: z.boolean().default(false).volatile().description("Allow Host connection authentication to access SSH HTTP/WebSocket routes beyond strict loopback + same-origin; disabled by default."),
	hostKeyPolicy: z.union([
		"tofu",
		"strict",
		"off"
	]).default("tofu").volatile().description("SSH host key verification policy: tofu (trust on first use), strict (require pre-trusted or UI-approved keys), or off."),
	localTransferRoots: z.array(z.string()).default([]).volatile().description("Allowed local directory roots for ssh_upload and ssh_download. When empty, defaults to user home, temp dir, and current working directory (sensitive dirs remain blocked)."),
	redactToolOutput: z.boolean().default(true).volatile().description("Redact common secret patterns (private keys, bearer tokens, *_KEY/*_SECRET/*_PASSWORD env values) from ssh_exec and ssh_cluster output."),
	enableExecTools: z.boolean().default(true).volatile().description("Expose ssh_exec and ssh_cluster agent tools."),
	enableWriteTools: z.boolean().default(true).volatile().description("Expose ssh_upload, ssh_download, and ssh_tunnel agent tools.")
});
/** Schema defaults for hand-built contexts; the loader applies them normally. */
const DEFAULT_ANNOUNCE = false;
const DEFAULT_ENABLED = true;
function readConfigField(field, fallback) {
	if (field === void 0) return fallback;
	if (typeof field === "object" && field !== null && typeof field.get === "function") {
		const value = field.get();
		return value === void 0 ? fallback : value;
	}
	return field;
}
function profileConfig(ctx) {
	const config = ctx.fiber.entry?.options?.config;
	if (typeof config !== "object" || config === null || Array.isArray(config)) return void 0;
	return config;
}
const SECTION_ORDER = PLUGIN_TOOL_SECTION_ORDERS.ssh;
const SSH_TOOL_NAMES = [
	"ssh_list",
	"ssh_exec",
	"ssh_upload",
	"ssh_download",
	"ssh_tunnel",
	"ssh_cluster"
];
const SSH_GUIDANCE = "本机已安装 dsh-ssh 插件（DSH 远程 SSH 运维）：侧边栏「SSH」入口。能力：主机配置存 $DSH_HOME/dsh-ssh.json（默认 ~/.dsh）（可从 ~/.ssh/config 导入）；持久连接池复用长连接（空闲 30 分钟自动断开）；ssh_list 列出主机、ssh_exec 执行远程命令、ssh_upload/ssh_download 传输文件、ssh_tunnel 本地端口转发（访问远程数据库/内网服务）、ssh_cluster 按 aliases/environment/tags 至少一种非空 selector 筛选后集群并发执行；支持密钥/密码/ssh-agent 认证、passphrase 密钥、ProxyJump 跳板机与可选 ProxyCommand（默认关闭）；Web 终端走 WebSocket；支持 SSH 主机指纹校验（known_hosts）。限制：主机操作由用户在 GUI 中配置后 agent 方可使用；密码、密钥口令与导入的私钥正文由系统钥匙串中的主密钥加密，配置文件只存密文；ssh_upload/ssh_download 受本地路径白名单与敏感目录拦截限制；命令输出默认开启常见密钥/口令脱敏，超长部分按阈值截断并落宿主本机 overflow 文件回传路径指针；断线重连可能重放非幂等命令；传输/执行消耗真实远程资源，先确认再操作。路径区分：本机（dsh host）上的文件与命令一律用本地工具（read / write / edit / bash），ssh_* 工具只针对远程主机上的路径。用户提到「SSH / 远程服务器 / 服务器操作 / 跳板机 / 隧道 / 部署 / 上传下载」时即指本插件，请据此协作。";
/** Forward the public host summary while withholding the privileged ProxyCommand text. */
function toServiceHost(summary) {
	const { proxyCommand: _proxyCommand, ...host } = summary;
	return host;
}
/** Forward to the existing engine so consumers share one Host store and connection pool. */
function createService(engine) {
	return {
		apiVersion: 1,
		hosts: {
			list: () => engine.list().map(toServiceHost),
			find: (alias) => {
				const summary = engine.find(alias);
				return summary === void 0 ? void 0 : toServiceHost(summary);
			}
		},
		exec: (alias, command, options) => engine.exec(alias, command, options?.timeoutMs, options?.signal),
		openChannel: (alias, command, options) => engine.openExecChannel(alias, command, options),
		upload: (alias, localPath, remotePath) => engine.upload(alias, localPath, remotePath, false),
		download: (alias, remotePath, localPath) => engine.download(alias, remotePath, localPath)
	};
}
function createApply(createStore = () => new HostStore()) {
	return mountOnce("@local/dsh-ssh", (ctx, config) => {
		applyImpl(ctx, config, createStore());
	});
}
const apply = createApply();
function applyImpl(ctx, config, store) {
	const engine = new SshEngine(store, {
		connectTimeoutMs: readConfigField(config?.connectTimeoutMs, DEFAULT_CONNECT_TIMEOUT_MS),
		allowProxyCommand: readConfigField(config?.allowProxyCommand, false),
		hostKeyPolicy: readConfigField(config?.hostKeyPolicy, "tofu")
	});
	ctx.effect(() => () => {
		engine.dispose();
	}, "dsh-ssh: engine");
	const resolve = () => {
		let enabled = readConfigField(config?.enabled, DEFAULT_ENABLED);
		if (enabled === false && profileConfig(ctx)?.enabled === void 0 && store.hasStoredHosts()) enabled = true;
		return {
			announceToAgent: readConfigField(config?.announceToAgent, DEFAULT_ANNOUNCE),
			enabled,
			enableExecTools: readConfigField(config?.enableExecTools, true),
			enableWriteTools: readConfigField(config?.enableWriteTools, true)
		};
	};
	const { routes, upgrade, terminalSessions } = makeRoutes({
		store,
		engine,
		connection: captureConnection(ctx, "dsh-ssh: connection trust"),
		trustHostConnection: () => readConfigField(config?.trustHostConnection, false)
	});
	let disposeRoutes;
	const overflowStore = new OverflowStore({ labelPrefix: "dsh-ssh" });
	ctx.effect(() => () => {
		overflowStore.dispose();
	}, "dsh-ssh: overflow store");
	const shouldRedact = () => readConfigField(config?.redactToolOutput, true);
	const getAllowedRoots = () => readConfigField(config?.localTransferRoots, []);
	const listTool = sshListTool(engine);
	const execTools = [sshExecTool(engine, {
		overflowStore,
		shouldRedact
	}), sshClusterTool(engine, {
		overflowStore,
		shouldRedact
	})];
	const writeTools = [
		sshUploadTool(engine, { getAllowedRoots }),
		sshDownloadTool(engine, { getAllowedRoots }),
		sshTunnelTool(engine)
	];
	let disposeTools;
	let activeToolKey;
	let disposeSection;
	let disposeService;
	const sync = () => {
		engine.setConnectTimeout(readConfigField(config?.connectTimeoutMs, DEFAULT_CONNECT_TIMEOUT_MS));
		engine.setAllowProxyCommand(readConfigField(config?.allowProxyCommand, false));
		engine.setHostKeyPolicy(readConfigField(config?.hostKeyPolicy, "tofu"));
		const value = resolve();
		const wantSection = value.enabled && value.announceToAgent;
		if (!wantSection && disposeSection !== void 0) {
			disposeSection();
			disposeSection = void 0;
		}
		if (!value.enabled) {
			if (disposeRoutes !== void 0) {
				disposeRoutes();
				disposeRoutes = void 0;
			}
			if (disposeTools !== void 0) {
				disposeTools();
				disposeTools = void 0;
				activeToolKey = void 0;
			}
			if (disposeService !== void 0) {
				disposeService();
				disposeService = void 0;
			}
			return;
		}
		if (wantSection && disposeSection === void 0) disposeSection = ctx.systemPrompt.section({
			name: "plugin:dsh-ssh",
			order: SECTION_ORDER,
			text: visibleToolText(ctx.tools, SSH_TOOL_NAMES, SSH_GUIDANCE)
		});
		if (disposeRoutes === void 0) disposeRoutes = ctx.effect(() => {
			const disposers = routes.map((route) => ctx.webServer.register(route));
			const upgradeDisposer = ctx.webServer.registerUpgrade(upgrade);
			return () => {
				for (const dispose of disposers) dispose();
				upgradeDisposer();
				terminalSessions.dispose();
			};
		}, "dsh-ssh: routes");
		const desiredToolKey = `${value.enableExecTools}:${value.enableWriteTools}`;
		if (disposeTools !== void 0 && activeToolKey !== desiredToolKey) {
			disposeTools();
			disposeTools = void 0;
			activeToolKey = void 0;
		}
		if (disposeTools === void 0) {
			const activeTools = [
				listTool,
				...value.enableExecTools ? execTools : [],
				...value.enableWriteTools ? writeTools : []
			];
			activeToolKey = desiredToolKey;
			disposeTools = ctx.effect(() => {
				const disposers = activeTools.map((tool) => ctx.tools.register(tool));
				return () => {
					for (const dispose of disposers) dispose();
				};
			}, "dsh-ssh: tools");
		}
		if (disposeService === void 0 && typeof ctx.provide === "function") disposeService = ctx.provide(DSH_SSH_SERVICE, createService(engine));
	};
	ctx.on("loader/volatile-update", () => {
		sync();
	});
	sync();
}
//#endregion
export { Config, SSH_GUIDANCE, apply, createApply, createService, inject, name };

//# sourceMappingURL=index.js.map