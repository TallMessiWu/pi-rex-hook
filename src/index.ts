/**
 * Rex Hook Extension for Pi
 *
 * Bridges Rex's `session-start` hook into Pi when running inside a Rex terminal
 * (`REX_BLOCK` is set), and manages smart two-level naming (Session + Tab/Window):
 *
 * - Provides a dedicated `rex_rename` tool so renames are tracked immediately and
 *   reliably across all providers (including ACP/native-tool providers and parallel tabs),
 *   with code-level protection against overwriting user-locked labels.
 * - Agent-named sessions and tabs can be automatically updated when tasks pivot,
 *   and automatically generalized when multiple tabs (or multiple splits in a tab)
 *   work on sibling subtasks (e.g. `PR44363检视意见` + `PR 44364` -> `PR检视意见`).
 * - Manually renamed sessions or tabs (in Rex UI, CLI, or via `/rex-name`,
 *   `/rex-tab-name`, `/rex-lock`) are locked independently and never overwritten
 *   automatically.
 * - Closed Rex sessions and tabs on the current server are automatically pruned
 *   from the local state file on `session_start`.
 * - Labels follow the user's language (Chinese or English).
 */

import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const execFileAsync = promisify(execFile);

const PRUNE_MAX_AGE_MS = 90 * 24 * 60 * 60 * 1000;
const EXEC_TIMEOUT_MS = 2000;

export type RexTargetKind = "session" | "window";

export interface RexLabelRecord {
	kind?: RexTargetKind;
	sessionId?: string;
	autoLabel?: string;
	locked?: boolean;
	server?: string;
	updatedAt: number;
}

/** @deprecated Alias kept for backward compatibility */
export type RexSessionRecord = RexLabelRecord;

export type RexLabelStore = Record<string, RexLabelRecord>;

export interface RexSessionInfo {
	sessionId: string;
	label: string;
}

export interface RexPaneInfo {
	probed: boolean;
	title?: string;
	program?: string;
	cwd?: string;
	isShell?: boolean;
}

export interface RexBlockInfo {
	blockId: string;
	label: string;
	isSelf?: boolean;
	skipped?: boolean;
	info?: RexPaneInfo | null;
}

export interface RexWindowInfo {
	windowId: string;
	label: string;
	blockIds: string[];
	blockCount: number;
	blocks?: RexBlockInfo[];
}

export interface RexInspectState {
	sessionId: string;
	sessionLabel: string;
	windows: RexWindowInfo[];
	currentWindow: RexWindowInfo | null;
}

export type OwnershipMode = "auto-managed" | "inspect-first" | "manual-locked";

export interface RexResolvedState {
	baseContext: string;
	inspect: RexInspectState;
	sessionMode: OwnershipMode;
	windowMode: OwnershipMode | null;
}

export interface RexRenameParams {
	sessionLabel?: string;
	windowLabel?: string;
	userRequested?: boolean;
	lock?: boolean;
}

export interface RexRenameOutcome {
	ok: boolean;
	summary: string;
	sessionRenamed: boolean;
	sessionSkippedLocked: boolean;
	windowRenamed: boolean;
	windowSkippedLocked: boolean;
}

export function getStorePath(): string {
	const agentDir = process.env.PI_CODING_AGENT_DIR?.trim() || path.join(os.homedir(), ".pi", "agent");
	return path.join(agentDir, "rex-session-labels.json");
}

function getRexBin(): string {
	return process.env.REX_BIN_DIR ? path.join(process.env.REX_BIN_DIR, "rex") : "rex";
}

export function getCurrentServer(): string {
	return process.env.REX_SERVER?.trim() || "local";
}

export function getCurrentBlockId(): string {
	return process.env.REX_BLOCK?.trim() || "";
}

export function isInRex(): boolean {
	return Boolean(getCurrentBlockId());
}

async function runRex(args: string[]): Promise<string | null> {
	try {
		const { stdout } = await execFileAsync(getRexBin(), args, {
			timeout: EXEC_TIMEOUT_MS,
			maxBuffer: 256 * 1024,
			windowsHide: true,
		});
		return stdout;
	} catch {
		return null;
	}
}

export function sanitizeLabel(raw: unknown): string {
	if (typeof raw !== "string") return "";
	let cleaned = raw.replace(/[\r\n]+/g, " ").replace(/\s+/g, " ").trim();
	// Strip matching outer quotes/backticks models occasionally wrap labels in.
	if (
		cleaned.length >= 2 &&
		((cleaned.startsWith('"') && cleaned.endsWith('"')) ||
			(cleaned.startsWith("'") && cleaned.endsWith("'")) ||
			(cleaned.startsWith("`") && cleaned.endsWith("`")))
	) {
		cleaned = cleaned.slice(1, -1).trim();
	}
	return cleaned;
}

export function parseSessionInspect(
	raw: string,
	currentBlockId = getCurrentBlockId(),
): RexInspectState | null {
	try {
		const data = JSON.parse(raw) as {
			session_id?: unknown;
			label?: unknown;
			active_window_id?: unknown;
			windows?: unknown;
		};
		if (typeof data.session_id !== "string" || !data.session_id) return null;

		const windows: RexWindowInfo[] = [];
		if (Array.isArray(data.windows)) {
			for (const w of data.windows) {
				if (!w || typeof w !== "object") continue;
				const win = w as {
					window_id?: unknown;
					label?: unknown;
					layers?: unknown;
				};
				if (typeof win.window_id !== "string" || !win.window_id) continue;

				const blockIds: string[] = [];
				const blocks: RexBlockInfo[] = [];
				if (Array.isArray(win.layers)) {
					for (const layer of win.layers) {
						if (!layer || typeof layer !== "object") continue;
						const layerBlocks = (layer as { blocks?: unknown }).blocks;
						if (!Array.isArray(layerBlocks)) continue;
						for (const block of layerBlocks) {
							if (
								block &&
								typeof block === "object" &&
								typeof (block as { block_id?: unknown }).block_id === "string"
							) {
								const b = block as { block_id: string; label?: unknown };
								blockIds.push(b.block_id);
								blocks.push({
									blockId: b.block_id,
									label: typeof b.label === "string" ? b.label.trim() : "",
								});
							}
						}
					}
				}

				windows.push({
					windowId: win.window_id,
					label: typeof win.label === "string" ? win.label.trim() : "",
					blockIds,
					blocks,
					blockCount: blockIds.length,
				});
			}
		}

		let currentWindow: RexWindowInfo | null = null;
		if (currentBlockId) {
			currentWindow = windows.find((w) => w.blockIds.includes(currentBlockId)) ?? null;
		}
		if (!currentWindow && typeof data.active_window_id === "string") {
			currentWindow = windows.find((w) => w.windowId === data.active_window_id) ?? null;
		}
		if (!currentWindow && windows.length > 0) {
			currentWindow = windows[0];
		}

		return {
			sessionId: data.session_id,
			sessionLabel: typeof data.label === "string" ? data.label.trim() : "",
			windows,
			currentWindow,
		};
	} catch {
		return null;
	}
}

type ExecRex = (args: string[]) => Promise<string | null>;

const SHELL_PROGRAMS = new Set(["zsh", "bash", "fish", "sh", "nu", "pwsh", "login"]);
const TITLE_MAX_LEN = 80;
const MAX_LAYOUT_PANES = 16;

/**
 * Clean a terminal title for prompt use: drop spinner / status glyph prefixes,
 * backticks, extra whitespace, and cap the length.
 */
export function normalizeTerminalTitle(raw: unknown): string {
	if (typeof raw !== "string") return "";
	let s = raw.replace(/[\u2800-\u28FF]/g, " ");
	s = s.replace(/[\r\n]+/g, " ").replace(/`/g, "'");
	s = s.replace(/^(?:[\s✳✶✻✽·•●○◐◓◑◒*]|🔔|⚠️?)+/u, "");
	s = s.replace(/\s+/g, " ").trim();
	if (!s) return "";
	const chars = Array.from(s);
	if (chars.length > TITLE_MAX_LEN) {
		s = `${chars.slice(0, TITLE_MAX_LEN).join("").trimEnd()}…`;
	}
	return s;
}

const GREETING_RE =
	/^(?:hi|hello|hey|yo|sup|test|ping|你好|您好|哈喽|嗨|在吗|在么|测试|在不在)[!！?？。.、~\s]*$/i;

/** Return true for empty or pure short greeting inputs that don't identify a task yet. */
export function isShortGreeting(text: unknown): boolean {
	if (typeof text !== "string") return true;
	const trimmed = text.trim();
	if (!trimmed) return true;
	return GREETING_RE.test(trimmed);
}

/** Return true if either Rex session or current multi-pane tab is eligible for automatic naming. */
export function needsRexAutoNaming(
	inspect: RexInspectState,
	sessionMode: OwnershipMode,
	windowMode: OwnershipMode | null,
): boolean {
	const needsSession = sessionMode !== "manual-locked";
	const needsWindow = Boolean(
		inspect?.currentWindow &&
			inspect.currentWindow.blockCount > 1 &&
			windowMode !== "manual-locked",
	);
	return needsSession || needsWindow;
}

/** Decide at the end of a turn whether one-time naming is finished for this session. */
export function shouldMarkNamingDone(params: {
	sessionMode: OwnershipMode;
	windowMode: OwnershipMode | null;
	sessionLabel: string;
	windowLabel: string;
	windowBlockCount?: number;
	renamedThisSession: boolean;
	sessionChanged: boolean;
	windowChanged: boolean;
	lastUserPrompt: string;
	namingPromptTurns: number;
}): boolean {
	const blockCount = params.windowBlockCount ?? 2;
	const noRexTarget =
		params.sessionMode === "manual-locked" &&
		(params.windowMode === null || params.windowMode === "manual-locked" || blockCount <= 1);
	if (noRexTarget) return true;
	if (params.renamedThisSession || params.sessionChanged || params.windowChanged) return true;
	const turns = params.namingPromptTurns ?? 1;
	if (isShortGreeting(params.lastUserPrompt) && turns < 2) return false;
	if (turns >= 2) return true;
	const sessionDone =
		params.sessionMode === "manual-locked" || !isBuiltinPlaceholder(params.sessionLabel);
	const windowDone =
		params.windowMode === null ||
		params.windowMode === "manual-locked" ||
		blockCount <= 1 ||
		!isBuiltinWindowPlaceholder(params.windowLabel);
	return sessionDone && windowDone;
}

/** Static, cache-friendly naming notice used once one-time naming is complete. */
export function buildCompletedNamingInstructions(): string {
	return [
		"## Rex Session & Tab Naming",
		"Automatic naming for this conversation is complete. Do NOT automatically rename the Rex session or tab.",
		"Only call `rex_rename` with `userRequested: true` if the user explicitly asks in natural language to rename them.",
	].join("\n");
}

function parseJsonSafe(raw: string | null): any {
	if (!raw) return null;
	try {
		return JSON.parse(raw);
	} catch {
		return null;
	}
}

/**
 * Probe a single pane: prefer its terminal title, otherwise its foreground process.
 * Never throws.
 */
export async function probePane(blockId: string, execRex: ExecRex = runRex): Promise<RexPaneInfo> {
	try {
		const titleData = parseJsonSafe(await execRex(["block", "call", "-b", blockId, "title"]));
		const title = normalizeTerminalTitle(titleData?.title);
		if (title) return { probed: true, title };

		const procData = parseJsonSafe(await execRex(["block", "call", "-b", blockId, "process"]));
		const fg = procData?.foreground;
		if (!fg || typeof fg !== "object") return { probed: false };

		let program = "";
		if (typeof fg.argv0 === "string" && fg.argv0.trim()) {
			program = path.basename(fg.argv0.trim()).replace(/^-/, "");
		}
		if (!program && typeof fg.name === "string") program = fg.name.trim();
		if (!program) return { probed: false };

		const cwd = typeof fg.cwd === "string" && fg.cwd ? path.basename(fg.cwd) : "";
		return { probed: true, program, cwd, isShell: SHELL_PROGRAMS.has(program) };
	} catch {
		return { probed: false };
	}
}

/**
 * Return a NEW inspect object whose windows carry `blocks` annotated with
 * per-pane info (title / foreground program). The current pane is never probed.
 */
export async function enrichInspectWithBlockInfo(
	inspect: RexInspectState | null,
	execRex: ExecRex = runRex,
	options: { maxProbes?: number; currentBlockId?: string } = {},
): Promise<RexInspectState | null> {
	if (!inspect) return null;
	const maxProbes = options.maxProbes ?? 16;
	const currentBlockId = options.currentBlockId ?? getCurrentBlockId();

	let probeBudget = maxProbes;
	const windows: RexWindowInfo[] = await Promise.all(
		inspect.windows.map(async (w) => {
			const baseBlocks: RexBlockInfo[] =
				w.blocks ?? w.blockIds.map((id) => ({ blockId: id, label: "" }));
			const blocks = await Promise.all(
				baseBlocks.map(async (b): Promise<RexBlockInfo> => {
					if (currentBlockId && b.blockId === currentBlockId) {
						return { ...b, isSelf: true };
					}
					if (probeBudget <= 0) {
						return { ...b, info: null, skipped: true };
					}
					probeBudget -= 1;
					return { ...b, info: await probePane(b.blockId, execRex) };
				}),
			);
			return { ...w, blocks };
		}),
	);

	const currentWindow = inspect.currentWindow
		? (windows.find((w) => w.windowId === inspect.currentWindow?.windowId) ?? null)
		: null;
	return { ...inspect, windows, currentWindow };
}

/** Describe one pane for the naming prompt. */
export function describePane(block: RexBlockInfo): string {
	if (block.isSelf) return "this conversation (you)";
	const label = (block.label || "").trim();
	const prefix =
		label && !/^shell$/i.test(label) && !isBuiltinWindowPlaceholder(label) ? `\`${label}\` — ` : "";
	const info = block.info;
	if (info?.title) return `${prefix}"${info.title}"`;
	if (info?.program) {
		if (info.isShell) {
			return `${prefix}idle shell (${info.program}${info.cwd ? `, in ${info.cwd}` : ""})`;
		}
		return `${prefix}${info.program}${info.cwd ? ` (in ${info.cwd})` : ""}`;
	}
	if (block.skipped) return `${prefix}(not inspected)`;
	return `${prefix}(no info)`;
}

function windowBlocksForLayout(w: RexWindowInfo): RexBlockInfo[] {
	return w.blocks ?? w.blockIds.map((id) => ({ blockId: id, label: "" }));
}

function buildLayoutLines(inspect: RexInspectState): string[] {
	const currentId = inspect.currentWindow?.windowId ?? null;
	const ordered = [
		...inspect.windows.filter((w) => w.windowId === currentId),
		...inspect.windows.filter((w) => w.windowId !== currentId),
	];
	const lines: string[] = [
		"Session layout (tab → panes; pane info = terminal title or foreground program):",
	];
	let rendered = 0;
	let total = 0;
	for (const w of ordered) total += windowBlocksForLayout(w).length;
	for (const w of ordered) {
		const isCurrent = w.windowId === currentId;
		const tag = isCurrent
			? " (current tab)"
			: isBuiltinWindowPlaceholder(w.label)
				? " (default name)"
				: "";
		lines.push(`- Tab \`${w.label || "(empty)"}\`${tag}:`);
		for (const b of windowBlocksForLayout(w)) {
			if (rendered >= MAX_LAYOUT_PANES) break;
			lines.push(`  - ${describePane(b)}`);
			rendered += 1;
		}
	}
	if (total > rendered) {
		lines.push(`  - … (+${total - rendered} more panes)`);
	}
	return lines;
}

async function inspectRexSession(sessionId?: string): Promise<RexInspectState | null> {
	const args = sessionId
		? ["session", "inspect", sessionId, "--json"]
		: ["session", "inspect", "--json"];
	const out = await runRex(args);
	if (!out) return null;
	return parseSessionInspect(out, sessionId ? "" : getCurrentBlockId());
}

async function inspectRexState(): Promise<RexInspectState | null> {
	return inspectRexSession();
}

async function listLiveSessionIds(): Promise<Set<string> | null> {
	const out = await runRex(["session", "ls", "--json"]);
	if (!out) return null;
	try {
		const data = JSON.parse(out) as { sessions?: unknown };
		if (!Array.isArray(data.sessions)) return null;
		const ids = new Set<string>();
		for (const item of data.sessions) {
			if (
				item &&
				typeof item === "object" &&
				typeof (item as { session_id?: unknown }).session_id === "string"
			) {
				ids.add((item as { session_id: string }).session_id);
			}
		}
		return ids;
	} catch {
		return null;
	}
}

export function stripDefaultNamingParagraph(raw: string): string {
	const paragraphs = raw.trim().split(/\n{2,}/);
	const filtered = paragraphs.filter(
		(p) => !/^Name the session as part of handling\b/i.test(p.trim()),
	);
	return filtered.join("\n\n").trim();
}

/**
 * Built-in random session label word lists from Rex server's
 * `(*Sessions).generateDefaultSessionLabel` (`<adjective>-<noun>`).
 */
const REX_SESSION_ADJECTIVES = new Set([
	"amber",
	"arid",
	"bold",
	"brave",
	"calm",
	"cosmic",
	"crisp",
	"dawn",
	"drifting",
	"dusty",
	"eager",
	"electric",
	"fading",
	"floral",
	"gentle",
	"hidden",
	"humming",
	"icy",
	"lively",
	"lunar",
	"misty",
	"morning",
	"polished",
	"quiet",
	"restless",
	"rolling",
	"shy",
	"silent",
	"solar",
	"sparkling",
	"still",
	"sunlit",
	"tidal",
	"twilight",
	"wandering",
	"wispy",
]);

const REX_SESSION_NOUNS = new Set([
	"atoll",
	"basin",
	"bay",
	"brook",
	"canyon",
	"cedar",
	"cliff",
	"cove",
	"dune",
	"ember",
	"fjord",
	"forest",
	"glade",
	"harbour",
	"hollow",
	"lagoon",
	"meadow",
	"mesa",
	"moor",
	"orchard",
	"pine",
	"prairie",
	"reef",
	"ridge",
	"river",
	"shoal",
	"sierra",
	"spire",
	"steppe",
	"summit",
	"thicket",
	"tundra",
	"valley",
	"willow",
	"alcove",
	"bluff",
	"creek",
	"delta",
	"grotto",
	"isle",
	"marsh",
	"narrows",
	"oasis",
	"quarry",
	"savanna",
	"strait",
	"terrace",
	"vale",
]);

const REX_RANDOM_SESSION_RE = /^([a-z]+)-([a-z]+)(?:-\d+)?$/;

export function isRexRandomSessionLabel(label: string): boolean {
	const trimmed = label.trim().toLowerCase();
	const match = REX_RANDOM_SESSION_RE.exec(trimmed);
	if (!match) return false;
	return REX_SESSION_ADJECTIVES.has(match[1]) && REX_SESSION_NOUNS.has(match[2]);
}

export function isBuiltinPlaceholder(label: string): boolean {
	const trimmed = label.trim();
	if (!trimmed) return true;
	if (/^onboarding$/i.test(trimmed)) return true;
	if (/^session(?:\s+[a-z0-9-]+)?$/i.test(trimmed)) return true;
	if (/^untitled$/i.test(trimmed)) return true;
	if (isRexRandomSessionLabel(trimmed)) return true;
	return false;
}

export function isBuiltinWindowPlaceholder(label: string): boolean {
	const trimmed = label.trim();
	if (!trimmed) return true;
	if (/^window(?:\s+[a-z0-9-]+)?$/i.test(trimmed)) return true;
	if (/^tab(?:\s+[a-z0-9-]+)?$/i.test(trimmed)) return true;
	if (/^untitled$/i.test(trimmed)) return true;
	if (/^shell$/i.test(trimmed)) return true;
	return false;
}

export function isPlaceholderForKind(label: string, kind: RexTargetKind): boolean {
	return kind === "window" ? isBuiltinWindowPlaceholder(label) : isBuiltinPlaceholder(label);
}

export function loadStore(storePath = getStorePath()): RexLabelStore {
	try {
		const raw = readFileSync(storePath, "utf8");
		const parsed = JSON.parse(raw) as unknown;
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
		return parsed as RexLabelStore;
	} catch {
		return {};
	}
}

export function saveStore(store: RexLabelStore, storePath = getStorePath()): void {
	try {
		const cutoff = Date.now() - PRUNE_MAX_AGE_MS;
		const pruned: RexLabelStore = {};
		for (const [id, rec] of Object.entries(store)) {
			if (rec && typeof rec.updatedAt === "number" && rec.updatedAt >= cutoff) {
				pruned[id] = rec;
			}
		}
		mkdirSync(path.dirname(storePath), { recursive: true });
		const tmpPath = `${storePath}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
		writeFileSync(tmpPath, `${JSON.stringify(pruned, null, 2)}\n`, "utf8");
		renameSync(tmpPath, storePath);
	} catch {
		// Non-fatal: never interrupt the agent run if state persistence fails.
	}
}

function updateStoreEntry(
	id: string,
	updater: (prev: RexLabelRecord | undefined) => RexLabelRecord,
	storePath = getStorePath(),
): void {
	const store = loadStore(storePath);
	store[id] = updater(store[id]);
	saveStore(store, storePath);
}

export function pruneStoreEntries(
	store: RexLabelStore,
	liveSessionIds: Set<string>,
	currentSessionId: string,
	currentServer: string,
	now = Date.now(),
	currentWindowIds?: Set<string>,
): { next: RexLabelStore; removed: number } {
	// Safety check: only prune against live server list when our own session is confirmed present.
	if (!liveSessionIds.has(currentSessionId)) {
		return { next: { ...store }, removed: 0 };
	}

	const cutoff = now - PRUNE_MAX_AGE_MS;
	const next: RexLabelStore = {};
	let removed = 0;

	for (const [id, rec] of Object.entries(store)) {
		const isExpired = !rec || typeof rec.updatedAt !== "number" || rec.updatedAt < cutoff;
		const isSameServer = !rec?.server || rec.server === currentServer;
		const isWindow = rec?.kind === "window" || id.startsWith("window:");

		let isClosedOnServer = false;
		if (isSameServer) {
			if (isWindow) {
				if (rec?.sessionId && !liveSessionIds.has(rec.sessionId)) {
					isClosedOnServer = true;
				} else if (
					rec?.sessionId === currentSessionId &&
					currentWindowIds &&
					!currentWindowIds.has(id)
				) {
					isClosedOnServer = true;
				}
			} else if (!liveSessionIds.has(id)) {
				isClosedOnServer = true;
			}
		}

		if (isExpired || isClosedOnServer) {
			removed++;
		} else {
			next[id] = rec;
		}
	}

	return { next, removed };
}

async function pruneClosedEntries(inspect: RexInspectState): Promise<void> {
	const store = loadStore();
	if (Object.keys(store).length === 0) return;

	const liveIds = await listLiveSessionIds();
	if (!liveIds) return;

	const currentWindowIds = new Set(inspect.windows.map((w) => w.windowId));
	const { next, removed } = pruneStoreEntries(
		store,
		liveIds,
		inspect.sessionId,
		getCurrentServer(),
		Date.now(),
		currentWindowIds,
	);

	if (removed > 0) {
		saveStore(next);
	}
}

export function resolveTargetOwnership(
	target: { id: string; label: string; kind: RexTargetKind; sessionId?: string },
	storePath = getStorePath(),
	currentServer = getCurrentServer(),
): OwnershipMode {
	const store = loadStore(storePath);
	const record = store[target.id];

	if (record?.locked) {
		return "manual-locked";
	}

	if (record?.autoLabel) {
		if (target.label === record.autoLabel || isPlaceholderForKind(target.label, target.kind)) {
			return "auto-managed";
		}
		// Label changed externally from the last agent-written label -> user renamed it manually.
		store[target.id] = {
			...record,
			kind: target.kind,
			...(target.sessionId ? { sessionId: target.sessionId } : {}),
			locked: true,
			server: currentServer,
			updatedAt: Date.now(),
		};
		saveStore(store, storePath);
		return "manual-locked";
	}

	if (isPlaceholderForKind(target.label, target.kind)) {
		return "auto-managed";
	}

	return "inspect-first";
}

export function resolveOwnership(
	info: RexSessionInfo,
	storePath = getStorePath(),
	currentServer = getCurrentServer(),
): OwnershipMode {
	return resolveTargetOwnership(
		{ id: info.sessionId, label: info.label, kind: "session" },
		storePath,
		currentServer,
	);
}

const REX_GLOBAL_FLAGS =
	"(?:\\s+(?:(?:-[SCs]|--(?:server|client|session|timeout|color))(?:=\\S+|\\s+\\S+)|-v+|--verbose|--autostart(?:=\\S+)?))*";
const SESSION_CREATE_RE = new RegExp(`\\brex${REX_GLOBAL_FLAGS}\\s+(?:session\\s+)?new(?=\\s|$)`);
const WINDOW_CREATE_RE = new RegExp(`\\brex${REX_GLOBAL_FLAGS}\\s+window\\s+new(?=\\s|$)`);

export function detectRexCreateCommand(commandText: string): {
	sessionCreated: boolean;
	windowCreated: boolean;
} {
	if (!commandText) return { sessionCreated: false, windowCreated: false };
	return {
		sessionCreated: SESSION_CREATE_RE.test(commandText),
		windowCreated: WINDOW_CREATE_RE.test(commandText),
	};
}

export function extractTargetSessionFromCommand(commandText: string): string | null {
	if (!commandText) return null;
	const match = commandText.match(/(?:^|\s)(?:-s|--session)(?:=|\s+)['"]?(session:[a-zA-Z0-9-]+)['"]?/);
	return match ? match[1] : null;
}

export function extractCreatedIdsFromOutput(text: string): {
	sessionIds: string[];
	windowIds: string[];
} {
	const sessionIds = new Set<string>();
	const windowIds = new Set<string>();
	if (!text) return { sessionIds: [], windowIds: [] };

	for (const match of text.matchAll(/\bsession:[0-9a-f-]{8,}\b/gi)) {
		sessionIds.add(match[0]);
	}
	for (const match of text.matchAll(/\bwindow:[0-9a-f-]{8,}\b/gi)) {
		windowIds.add(match[0]);
	}

	return {
		sessionIds: [...sessionIds],
		windowIds: [...windowIds],
	};
}

function scanAssistantMessages(messages: unknown[], scanText: (text: string) => void): void {
	for (const msg of messages) {
		if (!msg || typeof msg !== "object") continue;
		const m = msg as { role?: unknown; content?: unknown };
		if (m.role !== "assistant") continue;
		if (typeof m.content === "string") {
			scanText(m.content);
			continue;
		}
		if (!Array.isArray(m.content)) continue;
		for (const block of m.content) {
			if (!block || typeof block !== "object") continue;
			const b = block as {
				type?: unknown;
				text?: unknown;
				thinking?: unknown;
				arguments?: unknown;
			};
			if (typeof b.text === "string") scanText(b.text);
			if (typeof b.thinking === "string") scanText(b.thinking);
			if (b.arguments !== undefined) {
				try {
					scanText(typeof b.arguments === "string" ? b.arguments : JSON.stringify(b.arguments));
				} catch {
					// Ignore non-serializable arguments
				}
			}
		}
	}
}

export function extractRenameEvidenceFromMessages(messages: unknown[]): {
	sessionRenamed: boolean;
	windowRenamed: boolean;
} {
	let sessionRenamed = false;
	let windowRenamed = false;

	scanAssistantMessages(messages, (text) => {
		if (!sessionRenamed && /\brex\b[^\n]*\bsession\s+rename\b/.test(text)) {
			sessionRenamed = true;
		}
		if (!windowRenamed && /\brex\b[^\n]*\bwindow\s+rename\b/.test(text)) {
			windowRenamed = true;
		}
	});

	return { sessionRenamed, windowRenamed };
}

export function extractCreateEvidenceFromMessages(messages: unknown[]): {
	sessionCreated: boolean;
	windowCreated: boolean;
	targetSessionIds: string[];
} {
	let sessionCreated = false;
	let windowCreated = false;
	const targetSessionIds = new Set<string>();

	scanAssistantMessages(messages, (text) => {
		const flags = detectRexCreateCommand(text);
		if (flags.sessionCreated) sessionCreated = true;
		if (flags.windowCreated) {
			windowCreated = true;
			const sid = extractTargetSessionFromCommand(text);
			if (sid) targetSessionIds.add(sid);
		}
	});

	return { sessionCreated, windowCreated, targetSessionIds: [...targetSessionIds] };
}

export async function registerAutoManagedCreatedTargets(
	params: {
		createdSessionIds?: Iterable<string>;
		createdWindows?: Array<{ windowId: string; sessionId: string; label: string }>;
	},
	deps: {
		inspectSession?: (sessionId: string) => Promise<RexInspectState | null>;
		storePath?: string;
		server?: string;
		now?: () => number;
	} = {},
): Promise<{ registeredSessionIds: string[]; registeredWindowIds: string[] }> {
	const storePath = deps.storePath ?? getStorePath();
	const server = deps.server ?? getCurrentServer();
	const now = deps.now ?? (() => Date.now());
	const inspectSession = deps.inspectSession ?? ((sid: string) => inspectRexSession(sid));

	const store = loadStore(storePath);
	const registeredSessionIds: string[] = [];
	const registeredWindowIds: string[] = [];
	let dirty = false;

	const uniqueSessionIds = new Set(params.createdSessionIds ?? []);
	for (const sid of uniqueSessionIds) {
		if (!sid) continue;
		const inspected = await inspectSession(sid);
		if (!inspected) continue;

		if (
			!store[sid] &&
			inspected.sessionLabel &&
			!isBuiltinPlaceholder(inspected.sessionLabel)
		) {
			store[sid] = {
				kind: "session",
				autoLabel: inspected.sessionLabel,
				locked: false,
				server,
				updatedAt: now(),
			};
			registeredSessionIds.push(sid);
			dirty = true;
		}

		for (const win of inspected.windows) {
			if (!win.windowId || store[win.windowId]) continue;
			if (!win.label || isBuiltinWindowPlaceholder(win.label)) continue;
			store[win.windowId] = {
				kind: "window",
				sessionId: sid,
				autoLabel: win.label,
				locked: false,
				server,
				updatedAt: now(),
			};
			registeredWindowIds.push(win.windowId);
			dirty = true;
		}
	}

	for (const win of params.createdWindows ?? []) {
		if (!win.windowId || !win.sessionId || store[win.windowId]) continue;
		if (!win.label || isBuiltinWindowPlaceholder(win.label)) continue;
		store[win.windowId] = {
			kind: "window",
			sessionId: win.sessionId,
			autoLabel: win.label,
			locked: false,
			server,
			updatedAt: now(),
		};
		registeredWindowIds.push(win.windowId);
		dirty = true;
	}

	if (dirty) {
		saveStore(store, storePath);
	}

	return { registeredSessionIds, registeredWindowIds };
}

export async function performProtectedRename(
	params: RexRenameParams,
	deps: {
		inspect: () => Promise<RexInspectState | null>;
		execRex: (args: string[]) => Promise<string | null>;
		storePath?: string;
		server?: string;
		now?: () => number;
	},
): Promise<RexRenameOutcome> {
	const storePath = deps.storePath ?? getStorePath();
	const server = deps.server ?? getCurrentServer();
	const now = deps.now ?? (() => Date.now());

	const nextSessionLabel = sanitizeLabel(params.sessionLabel);
	const nextWindowLabel = sanitizeLabel(params.windowLabel);
	const userRequested = Boolean(params.userRequested);
	const explicitLock = typeof params.lock === "boolean" ? params.lock : undefined;

	if (!nextSessionLabel && !nextWindowLabel) {
		return {
			ok: false,
			summary: "Provide at least one non-empty `sessionLabel` or `windowLabel`.",
			sessionRenamed: false,
			sessionSkippedLocked: false,
			windowRenamed: false,
			windowSkippedLocked: false,
		};
	}

	const live = await deps.inspect();
	if (!live) {
		return {
			ok: false,
			summary: "Failed to inspect current Rex session.",
			sessionRenamed: false,
			sessionSkippedLocked: false,
			windowRenamed: false,
			windowSkippedLocked: false,
		};
	}

	const messages: string[] = [];
	let sessionRenamed = false;
	let sessionSkippedLocked = false;
	let windowRenamed = false;
	let windowSkippedLocked = false;
	let anyFailed = false;

	if (nextSessionLabel) {
		const sessionMode = resolveTargetOwnership(
			{ id: live.sessionId, label: live.sessionLabel, kind: "session" },
			storePath,
			server,
		);
		if (sessionMode === "manual-locked" && !userRequested) {
			sessionSkippedLocked = true;
			messages.push(
				`Skipped session rename: current session label \`${live.sessionLabel}\` is user-locked.`,
			);
		} else {
			// If user explicitly asked to rename, lock it by default unless caller explicitly set lock: false.
			const shouldLock =
				explicitLock !== undefined
					? explicitLock
					: userRequested || sessionMode === "manual-locked";

			if (nextSessionLabel === live.sessionLabel) {
				updateStoreEntry(
					live.sessionId,
					(prev) =>
						shouldLock
							? {
									...prev,
									kind: "session",
									locked: true,
									server,
									updatedAt: now(),
								}
							: {
									kind: "session",
									autoLabel: nextSessionLabel,
									locked: false,
									server,
									updatedAt: now(),
								},
					storePath,
				);
				messages.push(
					`Session label unchanged (\`${nextSessionLabel}\`${shouldLock ? ", locked" : ""}).`,
				);
			} else {
				const res = await deps.execRex(["session", "rename", live.sessionId, nextSessionLabel]);
				if (res === null) {
					anyFailed = true;
					messages.push(`Failed to rename Rex session to \`${nextSessionLabel}\`.`);
				} else {
					sessionRenamed = true;
					updateStoreEntry(
						live.sessionId,
						(prev) =>
							shouldLock
								? {
										...prev,
										kind: "session",
										locked: true,
										server,
										updatedAt: now(),
									}
								: {
										kind: "session",
										autoLabel: nextSessionLabel,
										locked: false,
										server,
										updatedAt: now(),
									},
						storePath,
					);
					messages.push(
						`Renamed Rex session to \`${nextSessionLabel}\`${shouldLock ? " (locked)" : ""}.`,
					);
				}
			}
		}
	}

	if (nextWindowLabel) {
		if (!live.currentWindow) {
			anyFailed = true;
			messages.push("Failed to rename Rex tab: current window could not be resolved.");
		} else {
			const win = live.currentWindow;
			const windowMode = resolveTargetOwnership(
				{
					id: win.windowId,
					label: win.label,
					kind: "window",
					sessionId: live.sessionId,
				},
				storePath,
				server,
			);
			if (windowMode === "manual-locked" && !userRequested) {
				windowSkippedLocked = true;
				messages.push(`Skipped tab rename: current tab label \`${win.label}\` is user-locked.`);
			} else {
				const shouldLock =
					explicitLock !== undefined
						? explicitLock
						: userRequested || windowMode === "manual-locked";

				if (nextWindowLabel === win.label) {
					updateStoreEntry(
						win.windowId,
						(prev) =>
							shouldLock
								? {
										...prev,
										kind: "window",
										sessionId: live.sessionId,
										locked: true,
										server,
										updatedAt: now(),
									}
								: {
										kind: "window",
										sessionId: live.sessionId,
										autoLabel: nextWindowLabel,
										locked: false,
										server,
										updatedAt: now(),
									},
						storePath,
					);
					messages.push(`Tab label unchanged (\`${nextWindowLabel}\`${shouldLock ? ", locked" : ""}).`);
				} else {
					const res = await deps.execRex(["window", "rename", win.windowId, nextWindowLabel]);
					if (res === null) {
						anyFailed = true;
						messages.push(`Failed to rename Rex tab to \`${nextWindowLabel}\`.`);
					} else {
						windowRenamed = true;
						updateStoreEntry(
							win.windowId,
							(prev) =>
								shouldLock
									? {
											...prev,
											kind: "window",
											sessionId: live.sessionId,
											locked: true,
											server,
											updatedAt: now(),
										}
									: {
											kind: "window",
											sessionId: live.sessionId,
											autoLabel: nextWindowLabel,
											locked: false,
											server,
											updatedAt: now(),
										},
							storePath,
						);
						messages.push(
							`Renamed Rex tab to \`${nextWindowLabel}\`${shouldLock ? " (locked)" : ""}.`,
						);
					}
				}
			}
		}
	}

	return {
		ok: !anyFailed,
		summary: messages.join(" "),
		sessionRenamed,
		sessionSkippedLocked,
		windowRenamed,
		windowSkippedLocked,
	};
}

function formatModeLabel(mode: OwnershipMode): string {
	switch (mode) {
		case "auto-managed":
			return "auto-managed by agent";
		case "manual-locked":
			return "user-named / locked";
		case "inspect-first":
			return "untracked — may be a Rex auto-generated random label like `floral-ember` or a user-chosen name";
	}
}

export function buildNamingInstructions(
	inspect: RexInspectState,
	sessionMode: OwnershipMode,
	windowMode: OwnershipMode | null,
	options?: { conversationName?: string },
): string {
	const sessionDisplay = inspect.sessionLabel ? `\`${inspect.sessionLabel}\`` : "(empty)";
	const currentWin = inspect.currentWindow;
	const windowDisplay = currentWin?.label ? `\`${currentWin.label}\`` : "(empty)";
	const conversationName = options?.conversationName?.trim() || "";

	const lines: string[] = ["## Rex Session & Tab Naming Policy"];

	const tabCount = inspect.windows.length;
	const sessionMetaParts: string[] = [
		formatModeLabel(sessionMode),
		`${tabCount} ${tabCount === 1 ? "tab" : "tabs"}`,
	];
	lines.push(`Current Rex session label: ${sessionDisplay} (${sessionMetaParts.join("; ")}).`);

	if (currentWin && windowMode) {
		const paneCount = currentWin.blockCount;
		const winMetaParts: string[] = [
			formatModeLabel(windowMode),
			`${paneCount} ${paneCount === 1 ? "pane" : "panes"}`,
		];
		lines.push(`Current Rex tab (window) label: ${windowDisplay} (${winMetaParts.join("; ")}).`);
	}

	const bothLocked =
		sessionMode === "manual-locked" && (windowMode === null || windowMode === "manual-locked");
	const isMultiPaneTab = Boolean(currentWin && currentWin.blockCount > 1);
	const noRexTarget = !needsRexAutoNaming(inspect, sessionMode, windowMode);
	if (noRexTarget) {
		lines.push(
			bothLocked
				? "- Both the Rex session and current tab are user-locked. Do NOT automatically rename either of them."
				: "- The Rex session is user-locked and the current tab has only 1 pane, so do NOT automatically rename either of them (let Rex show the pane's own title).",
			"- Only call `rex_rename` with `userRequested: true` if the user explicitly asks to rename them.",
		);
		return lines.join("\n");
	}

	if (conversationName) {
		lines.push(`Current Pi conversation name: \`${conversationName}\`.`);
	}

	lines.push(...buildLayoutLines(inspect));

	lines.push(
		"- Always prefer calling the `rex_rename` tool (pass `sessionLabel`, `windowLabel`, or both in one call) instead of running `rex session rename` / `rex window rename` in shell, before loading `/skill:rex`.",
		"- If the user explicitly asks in natural language to rename the session or tab, call `rex_rename` with `userRequested: true` (this overrides locks and locks the user's chosen name by default unless `lock: false` is specified).",
	);

	if (sessionMode === "manual-locked") {
		lines.push(
			"- Session is user-locked: do NOT pass `sessionLabel` automatically (only with `userRequested: true` when explicitly asked).",
		);
	} else if (sessionMode === "inspect-first") {
		lines.push(
			"- Session is untracked: if its label is a meaningless random/generic placeholder (e.g. `floral-ember`, `Onboarding`, `default`), rename it on the first request that identifies the work. If it already looks like a meaningful project, repository, or user-chosen name (including any Chinese label or workspace name), treat it as user-named and do NOT overwrite it automatically.",
		);
	} else {
		lines.push(
			"- Session is auto-managed (unlocked): compare the current session label against ALL working tabs in the layout (plus your own task). If the current label is a placeholder, outdated, or too narrow to cover the active tabs (for example, it still reflects an earlier tab's topic after new tabs were added), actively call `rex_rename` with a new `sessionLabel` on the first request without waiting for the user to ask. Skip only if the current label already accurately summarizes all working tabs.",
		);
	}

	if (currentWin && windowMode === "manual-locked") {
		lines.push(
			"- Current tab is user-locked: do NOT pass `windowLabel` automatically (only with `userRequested: true` when explicitly asked).",
		);
	} else if (currentWin && windowMode === "inspect-first" && isMultiPaneTab) {
		lines.push(
			"- Current tab is untracked: rename it if its label is a generic placeholder (e.g. `Window 264dc4ae`, `shell`, `Untitled`); if it already looks like a meaningful user-chosen name, do NOT overwrite it automatically.",
		);
	} else if (currentWin && windowMode === "auto-managed" && isMultiPaneTab) {
		lines.push(
			"- Current tab is auto-managed (unlocked): compare the current tab label against all panes in this tab (plus your own task). If it is a placeholder, outdated, or too narrow, actively call `rex_rename` with an updated `windowLabel` on the first request without waiting for the user to ask. Skip only if the current label already accurately summarizes the tab.",
		);
	}

	lines.push(
		"- One-time naming: perform this naming decision ONCE on the first request that identifies the work (skip pure greetings). Once done, do NOT re-evaluate or rename on later turns even if the topic drifts, unless the user explicitly asks.",
	);

	if (currentWin && windowMode !== "manual-locked") {
		lines.push(
			isMultiPaneTab
				? "- Tab naming (`windowLabel`): this tab has multiple panes — synthesize one concise shared theme from all panes listed under the current tab (their titles/programs plus your own task); ignore idle shells and panes with no info."
				: "- Tab naming (`windowLabel`): this tab has only 1 pane — do NOT pass `windowLabel` automatically (let Rex display the pane's own title). Only rename a tab when it has multiple panes or when the user explicitly asks (`userRequested: true`).",
		);
	}

	if (sessionMode !== "manual-locked") {
		lines.push(
			"- Session naming (`sessionLabel`): the session label names the group of tabs. Derive it from every tab in the layout — use each tab's label, and for default-named tabs (e.g. `Window 1a2b3c4d`) use the pane titles under them; ignore tabs that are only idle shells. If only one tab has real work (including a single-tab session), the session label should match that tab's topic: call `rex_rename` with `sessionLabel` (omit `windowLabel` when the tab has only 1 pane). With several working tabs, choose a concise shared theme (e.g. `PR44363检视` + `PR44364检视` → `PR检视`); if they are unrelated, use a short umbrella or join the two main topics (e.g. `Clash排查与agy`) instead of copying only the current tab's topic. Capture the stable topic, not transient execution/batch/dispatch modifiers (avoid filler like `批量`, `并行`, `多个`, `调度`, `处理`, `意见`).",
		);
	}

	lines.push("- You can only rename the current tab and the session; never rename other tabs.");

	lines.push(
		"- Language & style: match the user's language. Prefer the shortest clear label without padding or filler words, while allowing longer labels when specific identifiers or qualifiers are genuinely needed for clarity. For Chinese conversations, use a concise Chinese/mixed topic phrase (e.g. `PR检视`, `排查PDF乱码`, `PR44363检视`); for English conversations, use concise lowercase words joined by hyphens, typically 2-4 words (e.g. `pr-review`, `fix-login-redirect`). No quotes or trailing punctuation.",
		"- Keep any mention of the rename brief (or omit it). If renaming fails, continue the task.",
	);

	return lines.join("\n");
}

const rexRenameParameters = {
	type: "object",
	properties: {
		sessionLabel: {
			type: "string",
			description:
				"New concise label for the current Rex session (sidebar). Omit to leave unchanged.",
		},
		windowLabel: {
			type: "string",
			description: "New concise label for the current Rex tab (window). Omit to leave unchanged.",
		},
		userRequested: {
			type: "boolean",
			description:
				"Set true ONLY when the user explicitly asked to rename the session or tab. Defaults to locking the chosen label so auto-naming will not overwrite it.",
		},
		lock: {
			type: "boolean",
			description:
				"Optional explicit lock state after renaming. Defaults to true when userRequested is true, otherwise preserves auto-managed state.",
		},
	},
	additionalProperties: false,
} as const;

export default function (pi: ExtensionAPI) {
	let cachedBaseContext: string | null | undefined = undefined;
	let lastKnownInspect: RexInspectState | null = null;
	let lastKnownLiveSessionIds: Set<string> | null = null;
	let lastSessionMode: OwnershipMode | null = null;
	let lastWindowMode: OwnershipMode | null = null;
	let namingDone = false;
	let namingPromptTurns = 0;
	let renamedThisSession = false;
	let injectedNamingThisTurn = false;
	let lastUserPromptText = "";
	let turnStartSnapshot: {
		inspect: RexInspectState;
		sessionMode: OwnershipMode;
		windowMode: OwnershipMode | null;
		liveSessionIds: Set<string> | null;
		windowIds: Set<string>;
	} | null = null;

	function extractToolResultText(content: unknown): string {
		if (typeof content === "string") return content;
		if (!Array.isArray(content)) return "";
		const parts: string[] = [];
		for (const item of content) {
			if (item && typeof item === "object" && typeof (item as { text?: unknown }).text === "string") {
				parts.push((item as { text: string }).text);
			}
		}
		return parts.join("\n");
	}

	async function trackCreatedTargets(opts: {
		sessionCreated: boolean;
		windowCreated: boolean;
		prevLiveSessionIds: Set<string> | null;
		prevInspect: RexInspectState | null;
		liveInspect?: RexInspectState | null;
		outputText?: string;
		targetSessionIds?: string[];
	}): Promise<void> {
		const outputIds = extractCreatedIdsFromOutput(opts.outputText ?? "");
		const createdSessionIds = new Set<string>();
		const createdWindows: Array<{ windowId: string; sessionId: string; label: string }> = [];

		if (opts.sessionCreated) {
			for (const sid of outputIds.sessionIds) {
				createdSessionIds.add(sid);
			}
			const liveSessionIds = await listLiveSessionIds();
			if (liveSessionIds) {
				if (opts.prevLiveSessionIds) {
					for (const sid of liveSessionIds) {
						if (!opts.prevLiveSessionIds.has(sid)) {
							createdSessionIds.add(sid);
						}
					}
				}
				lastKnownLiveSessionIds = liveSessionIds;
			}
		}

		if (opts.windowCreated) {
			const live = opts.liveInspect ?? (await inspectRexState());
			if (live) {
				const prevWinIds = new Set((opts.prevInspect?.windows ?? []).map((w) => w.windowId));
				for (const win of live.windows) {
					if (!prevWinIds.has(win.windowId)) {
						createdWindows.push({
							windowId: win.windowId,
							sessionId: live.sessionId,
							label: win.label,
						});
					}
				}
				lastKnownInspect = live;
			}

			// Handle `rex window new -s <other-session>` when target session differs from current session.
			const currentSid = live?.sessionId ?? opts.prevInspect?.sessionId;
			const extraTargetSessions = new Set(opts.targetSessionIds ?? []);
			const outputWindowIdSet = new Set(outputIds.windowIds);
			for (const sid of extraTargetSessions) {
				if (!sid || sid === currentSid || createdSessionIds.has(sid)) continue;
				const targetInspect = await inspectRexSession(sid);
				if (!targetInspect) continue;
				for (const win of targetInspect.windows) {
					if (outputWindowIdSet.size === 0 || outputWindowIdSet.has(win.windowId)) {
						createdWindows.push({
							windowId: win.windowId,
							sessionId: sid,
							label: win.label,
						});
					}
				}
			}
		}

		if (createdSessionIds.size > 0 || createdWindows.length > 0) {
			await registerAutoManagedCreatedTargets({
				createdSessionIds,
				createdWindows,
			});
		}
	}

	async function getBaseContext(): Promise<string | null> {
		if (cachedBaseContext !== undefined) return cachedBaseContext;
		const raw = await runRex(["__internal", "session-start", "--agent", "pi"]);
		cachedBaseContext = raw ? stripDefaultNamingParagraph(raw) : null;
		return cachedBaseContext;
	}

	async function syncState(): Promise<RexResolvedState | null> {
		if (!isInRex()) return null;
		const [baseContext, inspect] = await Promise.all([getBaseContext(), inspectRexState()]);
		if (!baseContext || !inspect) return null;

		const sessionMode = resolveTargetOwnership({
			id: inspect.sessionId,
			label: inspect.sessionLabel,
			kind: "session",
		});
		const windowMode = inspect.currentWindow
			? resolveTargetOwnership({
					id: inspect.currentWindow.windowId,
					label: inspect.currentWindow.label,
					kind: "window",
					sessionId: inspect.sessionId,
				})
			: null;

		lastKnownInspect = inspect;
		lastSessionMode = sessionMode;
		lastWindowMode = windowMode;

		return { baseContext, inspect, sessionMode, windowMode };
	}

	function recordExternalShellRename(
		live: RexInspectState,
		prevInspect: RexInspectState | null,
		prevSessionMode: OwnershipMode | null,
		prevWindowMode: OwnershipMode | null,
		flags: { checkSession: boolean; checkWindow: boolean },
	): void {
		const server = getCurrentServer();
		const now = Date.now();

		if (flags.checkSession && live.sessionLabel && live.sessionLabel !== prevInspect?.sessionLabel) {
			const store = loadStore();
			if (prevSessionMode === "manual-locked" || store[live.sessionId]?.locked) {
				store[live.sessionId] = {
					...store[live.sessionId],
					kind: "session",
					locked: true,
					server,
					updatedAt: now,
				};
				lastSessionMode = "manual-locked";
			} else {
				store[live.sessionId] = {
					kind: "session",
					autoLabel: live.sessionLabel,
					locked: false,
					server,
					updatedAt: now,
				};
				lastSessionMode = "auto-managed";
			}
			saveStore(store);
		}

		if (
			flags.checkWindow &&
			live.currentWindow &&
			live.currentWindow.label &&
			live.currentWindow.label !== prevInspect?.currentWindow?.label
		) {
			const win = live.currentWindow;
			const store = loadStore();
			if (prevWindowMode === "manual-locked" || store[win.windowId]?.locked) {
				store[win.windowId] = {
					...store[win.windowId],
					kind: "window",
					sessionId: live.sessionId,
					locked: true,
					server,
					updatedAt: now,
				};
				lastWindowMode = "manual-locked";
			} else {
				store[win.windowId] = {
					kind: "window",
					sessionId: live.sessionId,
					autoLabel: win.label,
					locked: false,
					server,
					updatedAt: now,
				};
				lastWindowMode = "auto-managed";
			}
			saveStore(store);
		}

		lastKnownInspect = live;
	}

	if (isInRex()) {
		pi.registerTool({
			name: "rex_rename",
			label: "Rex Rename",
			description:
				"Rename the current Rex session (sidebar) and/or current Rex tab (window). Automatically tracks agent-managed labels and blocks overwriting user-locked labels unless userRequested is true.",
			promptSnippet:
				"Rename the current Rex session and/or tab while preserving user-locked labels",
			parameters: rexRenameParameters as any,
			async execute(_toolCallId, params) {
				const outcome = await performProtectedRename(params as RexRenameParams, {
					inspect: inspectRexState,
					execRex: runRex,
				});
				if (outcome.sessionRenamed || outcome.windowRenamed) {
					renamedThisSession = true;
					namingDone = true;
				}
				// Refresh cached state after rename so subsequent hooks see latest labels.
				await syncState();
				return {
					content: [{ type: "text", text: outcome.summary }],
					details: outcome,
				};
			},
		});
	}

	pi.on("session_start", async () => {
		namingDone = false;
		namingPromptTurns = 0;
		renamedThisSession = false;
		injectedNamingThisTurn = false;
		lastUserPromptText = "";
		if (!isInRex()) return;
		const [state, liveSessionIds] = await Promise.all([syncState(), listLiveSessionIds()]);
		if (liveSessionIds) {
			lastKnownLiveSessionIds = liveSessionIds;
		}
		if (state) {
			void pruneClosedEntries(state.inspect);
		}
	});

	pi.on("input", (event) => {
		lastUserPromptText =
			typeof (event as { text?: unknown })?.text === "string"
				? (event as { text: string }).text.trim()
				: "";
	});

	pi.on("before_agent_start", async (event) => {
		if (!isInRex()) return;
		const [state, liveSessionIds] = await Promise.all([syncState(), listLiveSessionIds()]);
		if (liveSessionIds) {
			lastKnownLiveSessionIds = liveSessionIds;
		}
		if (!state) return;
		turnStartSnapshot = {
			inspect: state.inspect,
			sessionMode: state.sessionMode,
			windowMode: state.windowMode,
			liveSessionIds: liveSessionIds ? new Set(liveSessionIds) : lastKnownLiveSessionIds ? new Set(lastKnownLiveSessionIds) : null,
			windowIds: new Set(state.inspect.windows.map((w) => w.windowId)),
		};

		if (namingDone) {
			event.systemPromptOptions.sections.rex = [
				state.baseContext,
				buildCompletedNamingInstructions(),
			].join("\n\n");
			injectedNamingThisTurn = false;
			return;
		}

		const noRexTarget = !needsRexAutoNaming(state.inspect, state.sessionMode, state.windowMode);
		if (noRexTarget) {
			namingDone = true;
			event.systemPromptOptions.sections.rex = [
				state.baseContext,
				buildCompletedNamingInstructions(),
			].join("\n\n");
			injectedNamingThisTurn = false;
			return;
		}

		const enriched = (await enrichInspectWithBlockInfo(state.inspect)) ?? state.inspect;
		const convName =
			typeof (pi as { getSessionName?: () => string | undefined }).getSessionName === "function"
				? ((pi as { getSessionName: () => string | undefined }).getSessionName() ?? "")
				: "";
		event.systemPromptOptions.sections.rex = [
			state.baseContext,
			buildNamingInstructions(enriched, state.sessionMode, state.windowMode, {
				conversationName: convName,
			}),
		].join("\n\n");
		injectedNamingThisTurn = true;
	});

	// Fallback tracker for direct shell / codemode calls to `rex session/window rename`
	// and `rex [session] new` / `rex window new`.
	pi.on("tool_result", async (event) => {
		if (!isInRex() || event.isError) return;
		let snippet = "";
		if (event.toolName === "bash" && typeof event.input.command === "string") {
			snippet = event.input.command;
		} else if (event.toolName === "codemode" && typeof event.input.code === "string") {
			snippet = event.input.code;
		} else {
			return;
		}

		const checkSession = /\brex\b[\s\S]*\bsession\s+rename\b/.test(snippet);
		const checkWindow = /\brex\b[\s\S]*\bwindow\s+rename\b/.test(snippet);
		const createFlags = detectRexCreateCommand(snippet);
		if (!checkSession && !checkWindow && !createFlags.sessionCreated && !createFlags.windowCreated) {
			return;
		}

		if (checkSession || checkWindow) {
			const live = await inspectRexState();
			if (live) {
				recordExternalShellRename(live, lastKnownInspect, lastSessionMode, lastWindowMode, {
					checkSession,
					checkWindow,
				});
				renamedThisSession = true;
				namingDone = true;
			}
		}

		if (createFlags.sessionCreated || createFlags.windowCreated) {
			const targetSid = extractTargetSessionFromCommand(snippet);
			await trackCreatedTargets({
				sessionCreated: createFlags.sessionCreated,
				windowCreated: createFlags.windowCreated,
				prevLiveSessionIds: lastKnownLiveSessionIds,
				prevInspect: lastKnownInspect,
				outputText: extractToolResultText((event as { content?: unknown }).content),
				targetSessionIds: targetSid ? [targetSid] : [],
			});
		}
	});

	// Fallback reconciliation for ACP / provider-native shell tools (e.g. Antigravity run_command)
	// that execute `rex session/window rename` or `rex new`/`rex window new` without firing Pi's `tool_result` event.
	pi.on("agent_end", async (event) => {
		if (!isInRex() || !turnStartSnapshot) return;
		const snapshot = turnStartSnapshot;
		turnStartSnapshot = null;

		const live = await inspectRexState();
		if (!live) return;

		const messages = Array.isArray(event.messages) ? event.messages : [];
		const evidence = extractRenameEvidenceFromMessages(messages);
		const createEvidence = extractCreateEvidenceFromMessages(messages);

		const sessionChanged =
			Boolean(live.sessionLabel) && live.sessionLabel !== snapshot.inspect.sessionLabel;
		const windowChanged =
			Boolean(live.currentWindow?.label) &&
			live.currentWindow?.label !== snapshot.inspect.currentWindow?.label;

		const shouldRecordSession =
			sessionChanged &&
			snapshot.sessionMode !== "manual-locked" &&
			(evidence.sessionRenamed || isBuiltinPlaceholder(snapshot.inspect.sessionLabel));

		const shouldRecordWindow =
			windowChanged &&
			snapshot.windowMode !== "manual-locked" &&
			(evidence.windowRenamed ||
				isBuiltinWindowPlaceholder(snapshot.inspect.currentWindow?.label ?? ""));

		if (shouldRecordSession || shouldRecordWindow) {
			recordExternalShellRename(
				live,
				snapshot.inspect,
				snapshot.sessionMode,
				snapshot.windowMode,
				{
					checkSession: shouldRecordSession,
					checkWindow: shouldRecordWindow,
				},
			);
		}

		if (createEvidence.sessionCreated || createEvidence.windowCreated) {
			await trackCreatedTargets({
				sessionCreated: createEvidence.sessionCreated,
				windowCreated: createEvidence.windowCreated,
				prevLiveSessionIds: snapshot.liveSessionIds,
				prevInspect: snapshot.inspect,
				liveInspect: live,
				targetSessionIds: createEvidence.targetSessionIds,
			});
		}

		if (injectedNamingThisTurn) {
			injectedNamingThisTurn = false;
			namingPromptTurns += 1;
			if (
				shouldMarkNamingDone({
					sessionMode: lastSessionMode ?? snapshot.sessionMode,
					windowMode: lastWindowMode ?? snapshot.windowMode,
					sessionLabel: live.sessionLabel,
					windowLabel: live.currentWindow?.label ?? "",
					windowBlockCount: live.currentWindow?.blockCount ?? 0,
					renamedThisSession,
					sessionChanged,
					windowChanged,
					lastUserPrompt: lastUserPromptText,
					namingPromptTurns,
				})
			) {
				namingDone = true;
			}
		}
	});

	function requireRex(ctx: ExtensionContext): boolean {
		if (!isInRex()) {
			ctx.ui.notify("当前未运行在 Rex 终端中（未检测到 REX_BLOCK）。", "warning");
			return false;
		}
		return true;
	}

	function parseScopeArg(args: string): "session" | "tab" | "all" | null {
		const normalized = args.trim().toLowerCase();
		if (!normalized || normalized === "session") return "session";
		if (normalized === "tab" || normalized === "window") return "tab";
		if (normalized === "all" || normalized === "both") return "all";
		return null;
	}

	pi.registerCommand("rex-name", {
		description: "Rename current Rex session and lock it against auto-renaming",
		handler: async (args, ctx) => {
			if (!requireRex(ctx)) return;
			const label = sanitizeLabel(args);
			if (!label) {
				ctx.ui.notify("用法: /rex-name <新名称>", "warning");
				return;
			}
			const liveBefore = await inspectRexState();
			const renameArgs = liveBefore
				? ["session", "rename", liveBefore.sessionId, label]
				: ["session", "rename", label];
			const out = await runRex(renameArgs);
			if (out === null) {
				ctx.ui.notify(`Rex session 重命名失败: ${label}`, "error");
				return;
			}
			const live = await inspectRexState();
			if (live) {
				updateStoreEntry(live.sessionId, (prev) => ({
					...prev,
					kind: "session",
					locked: true,
					server: getCurrentServer(),
					updatedAt: Date.now(),
				}));
				lastKnownInspect = live;
				lastSessionMode = "manual-locked";
				if (
					(live.currentWindow?.blockCount ?? 0) <= 1 ||
					lastWindowMode === null ||
					lastWindowMode === "manual-locked"
				) {
					namingDone = true;
				}
			}
			ctx.ui.notify(`Rex session 已重命名为「${label}」并锁定（不再自动覆盖）。`, "info");
		},
	});

	pi.registerCommand("rex-tab-name", {
		description: "Rename current Rex tab (window) and lock it against auto-renaming",
		handler: async (args, ctx) => {
			if (!requireRex(ctx)) return;
			const label = sanitizeLabel(args);
			if (!label) {
				ctx.ui.notify("用法: /rex-tab-name <新名称>", "warning");
				return;
			}
			const liveBefore = await inspectRexState();
			if (!liveBefore?.currentWindow) {
				ctx.ui.notify("无法获取当前 Rex tab 信息。", "error");
				return;
			}
			const out = await runRex(["window", "rename", liveBefore.currentWindow.windowId, label]);
			if (out === null) {
				ctx.ui.notify(`Rex tab 重命名失败: ${label}`, "error");
				return;
			}
			const live = await inspectRexState();
			if (live?.currentWindow) {
				updateStoreEntry(live.currentWindow.windowId, (prev) => ({
					...prev,
					kind: "window",
					sessionId: live.sessionId,
					locked: true,
					server: getCurrentServer(),
					updatedAt: Date.now(),
				}));
				lastKnownInspect = live;
				lastWindowMode = "manual-locked";
				if (lastSessionMode === "manual-locked") {
					namingDone = true;
				}
			}
			ctx.ui.notify(`当前 Rex tab 已重命名为「${label}」并锁定（不再自动覆盖）。`, "info");
		},
	});

	pi.registerCommand("rex-lock", {
		description: "Lock Rex session/tab name against automatic updates (/rex-lock [session|tab|all])",
		handler: async (args, ctx) => {
			if (!requireRex(ctx)) return;
			const scope = parseScopeArg(args);
			if (!scope) {
				ctx.ui.notify("用法: /rex-lock [session|tab|all]", "warning");
				return;
			}
			const live = await inspectRexState();
			if (!live) {
				ctx.ui.notify("无法获取当前 Rex session 信息。", "error");
				return;
			}
			const server = getCurrentServer();
			const now = Date.now();
			const lockedParts: string[] = [];

			if (scope === "session" || scope === "all") {
				updateStoreEntry(live.sessionId, (prev) => ({
					...prev,
					kind: "session",
					locked: true,
					server,
					updatedAt: now,
				}));
				lastSessionMode = "manual-locked";
				lockedParts.push(`Session「${live.sessionLabel || "(空)"}」`);
			}
			if ((scope === "tab" || scope === "all") && live.currentWindow) {
				const win = live.currentWindow;
				updateStoreEntry(win.windowId, (prev) => ({
					...prev,
					kind: "window",
					sessionId: live.sessionId,
					locked: true,
					server,
					updatedAt: now,
				}));
				lastWindowMode = "manual-locked";
				lockedParts.push(`Tab「${win.label || "(空)"}」`);
			}
			lastKnownInspect = live;
			ctx.ui.notify(`已锁定 ${lockedParts.join("、")}，不再自动更新。`, "info");
		},
	});

	pi.registerCommand("rex-unlock", {
		description: "Allow Pi to auto-update Rex session/tab name (/rex-unlock [session|tab|all])",
		handler: async (args, ctx) => {
			if (!requireRex(ctx)) return;
			const scope = parseScopeArg(args);
			if (!scope) {
				ctx.ui.notify("用法: /rex-unlock [session|tab|all]", "warning");
				return;
			}
			const live = await inspectRexState();
			if (!live) {
				ctx.ui.notify("无法获取当前 Rex session 信息。", "error");
				return;
			}
			const server = getCurrentServer();
			const now = Date.now();
			const unlockedParts: string[] = [];

			if (scope === "session" || scope === "all") {
				updateStoreEntry(live.sessionId, () => ({
					kind: "session",
					autoLabel: live.sessionLabel,
					locked: false,
					server,
					updatedAt: now,
				}));
				lastSessionMode = "auto-managed";
				unlockedParts.push(`Session「${live.sessionLabel || "(空)"}」`);
			}
			if ((scope === "tab" || scope === "all") && live.currentWindow) {
				const win = live.currentWindow;
				updateStoreEntry(win.windowId, () => ({
					kind: "window",
					sessionId: live.sessionId,
					autoLabel: win.label,
					locked: false,
					server,
					updatedAt: now,
				}));
				lastWindowMode = "auto-managed";
				unlockedParts.push(`Tab「${win.label || "(空)"}」`);
			}
			lastKnownInspect = live;
			ctx.ui.notify(`已解锁 ${unlockedParts.join("、")}，恢复随任务自动更新。`, "info");
		},
	});

	pi.registerCommand("rex-status", {
		description: "Show current Rex session and tab names and auto-naming status",
		handler: async (_args, ctx) => {
			if (!requireRex(ctx)) return;
			const state = await syncState();
			if (!state) {
				ctx.ui.notify("无法连接 Rex server 或获取 session 状态。", "error");
				return;
			}
			const modeText: Record<OwnershipMode, string> = {
				"auto-managed": "自动管理",
				"inspect-first": "首次观察",
				"manual-locked": "已锁定",
			};
			const parts = [
				`Session: ${state.inspect.sessionLabel || "(空)"} [${modeText[state.sessionMode]}]`,
			];
			if (state.inspect.currentWindow && state.windowMode) {
				parts.push(
					`Tab: ${state.inspect.currentWindow.label || "(空)"} [${modeText[state.windowMode]}]`,
				);
			}
			if (state.inspect.windows.length > 1) {
				parts.push(`共 ${state.inspect.windows.length} 个 Tab`);
			}
			ctx.ui.notify(parts.join(" | "), "info");
		},
	});
}
