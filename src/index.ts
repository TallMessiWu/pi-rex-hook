/**
 * Rex Hook Extension for Pi
 *
 * Bridges Rex's `session-start` hook into Pi when running inside a Rex terminal
 * (`REX_BLOCK` is set), and tracks whether the current Rex session label was set
 * by the agent or manually by the user:
 *
 * - Agent-named sessions can be automatically updated when the task changes.
 * - Manually renamed sessions (in Rex UI, CLI, or via `/rex-name` / `/rex-lock`)
 *   are locked and will not be overwritten automatically.
 * - Closed Rex sessions on the current server are automatically pruned from the
 *   local state file on `session_start`.
 * - Session labels follow the user's language (Chinese or English).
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

export interface RexSessionRecord {
	autoLabel?: string;
	locked?: boolean;
	server?: string;
	updatedAt: number;
}

export type RexLabelStore = Record<string, RexSessionRecord>;

export interface RexSessionInfo {
	sessionId: string;
	label: string;
}

export type OwnershipMode = "auto-managed" | "inspect-first" | "manual-locked";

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

export function isInRex(): boolean {
	return Boolean(process.env.REX_BLOCK?.trim());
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

async function inspectRexSession(): Promise<RexSessionInfo | null> {
	const out = await runRex(["session", "inspect", "--json"]);
	if (!out) return null;
	try {
		const data = JSON.parse(out) as { session_id?: unknown; label?: unknown };
		if (typeof data.session_id !== "string" || !data.session_id) return null;
		return {
			sessionId: data.session_id,
			label: typeof data.label === "string" ? data.label.trim() : "",
		};
	} catch {
		return null;
	}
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

export function isBuiltinPlaceholder(label: string): boolean {
	const trimmed = label.trim();
	if (!trimmed) return true;
	if (/^onboarding$/i.test(trimmed)) return true;
	if (/^session(?:\s+[a-z0-9-]+)?$/i.test(trimmed)) return true;
	if (/^untitled$/i.test(trimmed)) return true;
	return false;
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
		const tmpPath = `${storePath}.${process.pid}.tmp`;
		writeFileSync(tmpPath, `${JSON.stringify(pruned, null, 2)}\n`, "utf8");
		renameSync(tmpPath, storePath);
	} catch {
		// Non-fatal: never interrupt the agent run if state persistence fails.
	}
}

export function pruneStoreEntries(
	store: RexLabelStore,
	liveIds: Set<string>,
	currentSessionId: string,
	currentServer: string,
	now = Date.now(),
): { next: RexLabelStore; removed: number } {
	// Safety check: only prune against live server list when our own session is confirmed present.
	if (!liveIds.has(currentSessionId)) {
		return { next: { ...store }, removed: 0 };
	}

	const cutoff = now - PRUNE_MAX_AGE_MS;
	const next: RexLabelStore = {};
	let removed = 0;

	for (const [id, rec] of Object.entries(store)) {
		const isExpired = !rec || typeof rec.updatedAt !== "number" || rec.updatedAt < cutoff;
		const isSameServer = !rec?.server || rec.server === currentServer;
		const isClosedOnServer = isSameServer && !liveIds.has(id);
		if (isExpired || isClosedOnServer) {
			removed++;
		} else {
			next[id] = rec;
		}
	}

	return { next, removed };
}

async function pruneClosedSessions(currentSessionId: string): Promise<void> {
	const store = loadStore();
	if (Object.keys(store).length === 0) return;

	const liveIds = await listLiveSessionIds();
	if (!liveIds) return;

	const { next, removed } = pruneStoreEntries(
		store,
		liveIds,
		currentSessionId,
		getCurrentServer(),
	);

	if (removed > 0) {
		saveStore(next);
	}
}

export function resolveOwnership(
	info: RexSessionInfo,
	storePath = getStorePath(),
	currentServer = getCurrentServer(),
): OwnershipMode {
	const store = loadStore(storePath);
	const record = store[info.sessionId];

	if (record?.locked) {
		return "manual-locked";
	}

	if (record?.autoLabel) {
		if (info.label === record.autoLabel || isBuiltinPlaceholder(info.label)) {
			return "auto-managed";
		}
		// Label changed externally from the last agent-written label -> user renamed it manually.
		store[info.sessionId] = {
			...record,
			locked: true,
			server: currentServer,
			updatedAt: Date.now(),
		};
		saveStore(store, storePath);
		return "manual-locked";
	}

	if (isBuiltinPlaceholder(info.label)) {
		return "auto-managed";
	}

	return "inspect-first";
}

export function buildNamingInstructions(info: RexSessionInfo, mode: OwnershipMode): string {
	const labelDisplay = info.label ? `\`${info.label}\`` : "(empty)";

	const styleRule =
		"Language & style: match the user's language. For Chinese conversations, use a concise Chinese label (4-10 characters, e.g. `排查PDF乱码`, `配置Rex插件`); for English conversations, use 2-4 concise lowercase words joined by hyphens (e.g. `fix-login-redirect`). No quotes or trailing punctuation.";

	if (mode === "manual-locked") {
		return [
			"## Rex Session Naming Policy",
			`Current Rex session label: ${labelDisplay} (user-named / locked).`,
			"- Do NOT automatically rename this Rex session.",
			"- Only run `rex session rename <label>` if the user explicitly asks to rename it.",
		].join("\n");
	}

	if (mode === "auto-managed") {
		return [
			"## Rex Session Naming Policy",
			`Current Rex session label: ${labelDisplay} (auto-managed by agent).`,
			"- Name the Rex session as part of handling the first request that identifies the work, without waiting for the user to ask and before loading `/skill:rex`.",
			"- Skip greetings or vague questions that don't yet identify a task.",
			"- Update the label with `rex session rename <label>` if the workspace clearly pivots to a different task; keep the existing label while continuing the same task.",
			`- ${styleRule}`,
			"- Keep any mention of the rename brief (or omit it). If renaming fails, continue the task.",
		].join("\n");
	}

	// inspect-first: unseen session with a non-empty label (could be Rex's random
	// two-word generator like `floral-ember` OR a user-chosen project name).
	return [
		"## Rex Session Naming Policy",
		`Current Rex session label: ${labelDisplay} (untracked — may be a Rex auto-generated random label like \`floral-ember\` or a user-chosen project name).`,
		"- If the current label is a meaningless random/generic placeholder (e.g. unrelated two-word combinations like `floral-ember`, `Onboarding`, `default`), rename it on the first request that identifies the work using `rex session rename <label>`, without waiting for the user to ask.",
		"- If the current label already looks like a meaningful project, repository, or user-chosen name (including any Chinese label or name matching the workspace/project), treat it as user-named and do NOT overwrite it automatically.",
		`- ${styleRule}`,
		"- Keep any mention of the rename brief (or omit it). If renaming fails, continue the task.",
	].join("\n");
}

export default function (pi: ExtensionAPI) {
	let cachedBaseContext: string | null | undefined = undefined;
	let lastKnownInfo: RexSessionInfo | null = null;
	let lastMode: OwnershipMode | null = null;

	async function getBaseContext(): Promise<string | null> {
		if (cachedBaseContext !== undefined) return cachedBaseContext;
		const raw = await runRex(["__internal", "session-start", "--agent", "pi"]);
		cachedBaseContext = raw ? stripDefaultNamingParagraph(raw) : null;
		return cachedBaseContext;
	}

	async function syncState(): Promise<{
		baseContext: string;
		info: RexSessionInfo;
		mode: OwnershipMode;
	} | null> {
		if (!isInRex()) return null;
		const [baseContext, info] = await Promise.all([getBaseContext(), inspectRexSession()]);
		if (!baseContext || !info) return null;
		const mode = resolveOwnership(info);
		lastKnownInfo = info;
		lastMode = mode;
		return { baseContext, info, mode };
	}

	pi.on("session_start", async () => {
		if (!isInRex()) return;
		const state = await syncState();
		if (state) {
			void pruneClosedSessions(state.info.sessionId);
		}
	});

	pi.on("before_agent_start", async (event) => {
		if (!isInRex()) return;
		const state = await syncState();
		if (!state) return;
		event.systemPromptOptions.sections.rex = [
			state.baseContext,
			buildNamingInstructions(state.info, state.mode),
		].join("\n\n");
	});

	pi.on("tool_result", async (event) => {
		if (!isInRex() || event.toolName !== "bash" || event.isError) return;
		const command = typeof event.input.command === "string" ? event.input.command : "";
		if (!/\brex\b[\s\S]*\bsession\s+rename\b/.test(command)) return;

		const prevLabel = lastKnownInfo?.label;
		const prevMode = lastMode;
		const live = await inspectRexSession();
		if (!live) return;

		// Only update ownership record if THIS session's label actually changed.
		if (live.label && live.label !== prevLabel) {
			const store = loadStore();
			if (prevMode === "manual-locked" || store[live.sessionId]?.locked) {
				// Stay locked if the session was already user-locked.
				store[live.sessionId] = {
					...store[live.sessionId],
					locked: true,
					server: getCurrentServer(),
					updatedAt: Date.now(),
				};
				lastMode = "manual-locked";
			} else {
				store[live.sessionId] = {
					autoLabel: live.label,
					locked: false,
					server: getCurrentServer(),
					updatedAt: Date.now(),
				};
				lastMode = "auto-managed";
			}
			saveStore(store);
		}
		lastKnownInfo = live;
	});

	function requireRex(ctx: ExtensionContext): boolean {
		if (!isInRex()) {
			ctx.ui.notify("当前未运行在 Rex 终端中（未检测到 REX_BLOCK）。", "warning");
			return false;
		}
		return true;
	}

	pi.registerCommand("rex-name", {
		description: "Rename current Rex session and lock it against auto-renaming",
		handler: async (args, ctx) => {
			if (!requireRex(ctx)) return;
			const label = args.trim();
			if (!label) {
				ctx.ui.notify("用法: /rex-name <新名称>", "warning");
				return;
			}
			const out = await runRex(["session", "rename", label]);
			if (out === null) {
				ctx.ui.notify(`Rex session 重命名失败: ${label}`, "error");
				return;
			}
			const live = await inspectRexSession();
			if (live) {
				const store = loadStore();
				store[live.sessionId] = {
					...store[live.sessionId],
					locked: true,
					server: getCurrentServer(),
					updatedAt: Date.now(),
				};
				saveStore(store);
				lastKnownInfo = live;
				lastMode = "manual-locked";
			}
			ctx.ui.notify(`Rex session 已重命名为「${label}」并锁定（不再自动覆盖）。`, "info");
		},
	});

	pi.registerCommand("rex-lock", {
		description: "Lock current Rex session name against automatic updates",
		handler: async (_args, ctx) => {
			if (!requireRex(ctx)) return;
			const live = await inspectRexSession();
			if (!live) {
				ctx.ui.notify("无法获取当前 Rex session 信息。", "error");
				return;
			}
			const store = loadStore();
			store[live.sessionId] = {
				...store[live.sessionId],
				locked: true,
				server: getCurrentServer(),
				updatedAt: Date.now(),
			};
			saveStore(store);
			lastKnownInfo = live;
			lastMode = "manual-locked";
			ctx.ui.notify(`已锁定当前 Rex session 名称「${live.label}」，不再自动更新。`, "info");
		},
	});

	pi.registerCommand("rex-unlock", {
		description: "Allow Pi to automatically update current Rex session name",
		handler: async (_args, ctx) => {
			if (!requireRex(ctx)) return;
			const live = await inspectRexSession();
			if (!live) {
				ctx.ui.notify("无法获取当前 Rex session 信息。", "error");
				return;
			}
			const store = loadStore();
			store[live.sessionId] = {
				autoLabel: live.label,
				locked: false,
				server: getCurrentServer(),
				updatedAt: Date.now(),
			};
			saveStore(store);
			lastKnownInfo = live;
			lastMode = "auto-managed";
			ctx.ui.notify(`已解锁当前 Rex session「${live.label}」，允许随任务自动更新。`, "info");
		},
	});

	pi.registerCommand("rex-status", {
		description: "Show current Rex session name and auto-naming status",
		handler: async (_args, ctx) => {
			if (!requireRex(ctx)) return;
			const state = await syncState();
			if (!state) {
				ctx.ui.notify("无法连接 Rex server 或获取 session 状态。", "error");
				return;
			}
			const modeText: Record<OwnershipMode, string> = {
				"auto-managed": "自动管理（随任务更新）",
				"inspect-first": "首次观察（若为默认随机名则自动命名，否则保留）",
				"manual-locked": "已锁定（手动名称，禁止自动覆盖）",
			};
			ctx.ui.notify(
				`Rex session: ${state.info.label || "(空)"} | 状态: ${modeText[state.mode]}`,
				"info",
			);
		},
	});
}
