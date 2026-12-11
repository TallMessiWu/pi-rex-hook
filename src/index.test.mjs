import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import rexHookExtension, {
	buildBackgroundNamingPayload,
	buildBackgroundNamingSystemPrompt,
	buildCompletedNamingInstructions,
	buildNamingInstructions,
	buildStaticNamingNotice,
	clampReasoningForModel,
	describePane,
	detectRexCreateCommand,
	enrichInspectWithBlockInfo,
	executeBackgroundNaming,
	extractCreateEvidenceFromMessages,
	extractCreatedIdsFromOutput,
	extractProjectName,
	extractRenameEvidenceFromMessages,
	formatUserPromptForNaming,
	isBuiltinPlaceholder,
	isBuiltinWindowPlaceholder,
	isRexRandomSessionLabel,
	isShortGreeting,
	loadNamingConfig,
	loadStore,
	needsRexAutoNaming,
	normalizeTerminalTitle,
	parseBackgroundRenameResponse,
	parseSessionInspect,
	performProtectedRename,
	probePane,
	pruneStoreEntries,
	registerAutoManagedCreatedTargets,
	resolveModelRef,
	resolveOwnership,
	resolveTargetOwnership,
	sanitizeLabel,
	saveStore,
	shouldMarkNamingDone,
	stripDefaultNamingParagraph,
	summarizeSessionTabs,
} from "./index.ts";

test("stripDefaultNamingParagraph removes Rex default naming paragraph", () => {
	const raw = [
		"You're running in a Rex terminal.",
		"The rex skill (/skill:rex) provides instructions.",
		"Name the session as part of handling the first request that identifies the work.\nRun `rex session rename <label>`.",
	].join("\n\n");

	const stripped = stripDefaultNamingParagraph(raw);
	assert.match(stripped, /You're running in a Rex terminal\./);
	assert.match(stripped, /\/skill:rex/);
	assert.doesNotMatch(stripped, /Name the session as part of handling/);
});

test("placeholder detectors classify session and window placeholders", () => {
	assert.equal(isBuiltinPlaceholder(""), true);
	assert.equal(isBuiltinPlaceholder("Onboarding"), true);
	assert.equal(isBuiltinPlaceholder("Session 1"), true);
	assert.equal(isBuiltinPlaceholder("Untitled"), true);
	assert.equal(isBuiltinPlaceholder("floral-ember"), true);
	assert.equal(isBuiltinPlaceholder("drifting-meadow"), true);
	assert.equal(isBuiltinPlaceholder("quiet-meadow"), true);
	assert.equal(isBuiltinPlaceholder("drifting-meadow-2"), true);
	assert.equal(isRexRandomSessionLabel("amber-atoll"), true);
	assert.equal(isRexRandomSessionLabel("wispy-vale"), true);
	assert.equal(isRexRandomSessionLabel("sglang-forge"), false);
	assert.equal(isRexRandomSessionLabel("pr-review"), false);
	assert.equal(isRexRandomSessionLabel("fix-login"), false);
	assert.equal(isBuiltinPlaceholder("sglang-forge"), false);
	assert.equal(isBuiltinPlaceholder("pr-review"), false);

	assert.equal(isBuiltinWindowPlaceholder(""), true);
	assert.equal(isBuiltinWindowPlaceholder("Window 264dc4ae"), true);
	assert.equal(isBuiltinWindowPlaceholder("Tab 1"), true);
	assert.equal(isBuiltinWindowPlaceholder("shell"), true);
	assert.equal(isBuiltinWindowPlaceholder("Untitled"), true);
	assert.equal(isBuiltinWindowPlaceholder("PR44363检视"), false);
});

test("sanitizeLabel trims whitespace, newlines, and matching quotes", () => {
	assert.equal(sanitizeLabel("  `PR检视意见` \n "), "PR检视意见");
	assert.equal(sanitizeLabel('"fix-login"'), "fix-login");
	assert.equal(sanitizeLabel("   "), "");
});

test("parseSessionInspect resolves current window by REX_BLOCK even when unfocused", () => {
	const raw = JSON.stringify({
		session_id: "session:s1",
		label: "PR44363检视意见",
		active_window_id: "window:w1",
		windows: [
			{
				window_id: "window:w1",
				label: "PR44363检视",
				layers: [{ blocks: [{ block_id: "block:b1" }] }],
			},
			{
				window_id: "window:w2",
				label: "Window 36b4bb90",
				layers: [{ blocks: [{ block_id: "block:b2" }, { block_id: "block:b3" }] }],
			},
		],
	});

	const parsed = parseSessionInspect(raw, "block:b3");
	assert.ok(parsed);
	assert.equal(parsed.sessionId, "session:s1");
	assert.equal(parsed.sessionLabel, "PR44363检视意见");
	assert.equal(parsed.windows.length, 2);
	assert.equal(parsed.currentWindow?.windowId, "window:w2");
	assert.equal(parsed.currentWindow?.blockCount, 2);
	assert.deepEqual(parsed.currentWindow?.blocks, [
		{ blockId: "block:b2", label: "" },
		{ blockId: "block:b3", label: "" },
	]);
});

test("resolveOwnership & resolveTargetOwnership track session and window independently", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-test-"));
	const storePath = path.join(dir, "rex-session-labels.json");
	const sessionId = "session:01a251a2-0000-7000-8000-000000000001";
	const windowId = "window:01a251a2-0000-7000-8000-000000000002";

	try {
		assert.equal(
			resolveOwnership({ sessionId, label: "sglang-forge" }, storePath, "local"),
			"inspect-first",
		);
		assert.equal(
			resolveOwnership({ sessionId, label: "floral-ember" }, storePath, "local"),
			"auto-managed",
		);
		assert.equal(
			resolveOwnership({ sessionId, label: "Onboarding" }, storePath, "local"),
			"auto-managed",
		);
		assert.equal(
			resolveTargetOwnership(
				{ id: windowId, label: "Window 9f60a8d9", kind: "window", sessionId },
				storePath,
				"local",
			),
			"auto-managed",
		);

		saveStore(
			{
				[sessionId]: {
					kind: "session",
					autoLabel: "配置Rex插件",
					locked: false,
					server: "local",
					updatedAt: Date.now(),
				},
				[windowId]: {
					kind: "window",
					sessionId,
					autoLabel: "PR44363检视",
					locked: false,
					server: "local",
					updatedAt: Date.now(),
				},
			},
			storePath,
		);

		assert.equal(
			resolveOwnership({ sessionId, label: "配置Rex插件" }, storePath, "local"),
			"auto-managed",
		);

		// User manually renames session externally -> locks session only, window stays auto-managed.
		assert.equal(
			resolveOwnership({ sessionId, label: "sglang-forge" }, storePath, "local"),
			"manual-locked",
		);
		assert.equal(loadStore(storePath)[sessionId]?.locked, true);
		assert.equal(
			resolveTargetOwnership(
				{ id: windowId, label: "PR44363检视", kind: "window", sessionId },
				storePath,
				"local",
			),
			"auto-managed",
		);

		// User manually renames window externally -> locks window.
		assert.equal(
			resolveTargetOwnership(
				{ id: windowId, label: "我的标签页", kind: "window", sessionId },
				storePath,
				"local",
			),
			"manual-locked",
		);
		assert.equal(loadStore(storePath)[windowId]?.locked, true);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pruneStoreEntries cleans closed sessions, their tabs, and closed tabs in current session", () => {
	const now = Date.now();
	const liveId = "session:live";
	const closedLocalId = "session:closed-local";
	const remoteId = "session:remote-host";
	const expiredRemoteId = "session:expired-remote";
	const liveTab = "window:live-tab";
	const closedCurrentTab = "window:closed-current-tab";
	const deadSessionTab = "window:dead-session-tab";
	const remoteTab = "window:remote-tab";

	const store = {
		[liveId]: { kind: "session", autoLabel: "当前任务", server: "local", updatedAt: now },
		[closedLocalId]: { kind: "session", autoLabel: "已关闭", server: "local", updatedAt: now },
		[remoteId]: { kind: "session", autoLabel: "远程机器", server: "ssh://devbox", updatedAt: now },
		[expiredRemoteId]: {
			kind: "session",
			autoLabel: "过期远程",
			server: "ssh://oldbox",
			updatedAt: now - 100 * 24 * 60 * 60 * 1000,
		},
		[liveTab]: {
			kind: "window",
			sessionId: liveId,
			autoLabel: "PR44363",
			server: "local",
			updatedAt: now,
		},
		[closedCurrentTab]: {
			kind: "window",
			sessionId: liveId,
			autoLabel: "旧标签",
			server: "local",
			updatedAt: now,
		},
		[deadSessionTab]: {
			kind: "window",
			sessionId: closedLocalId,
			autoLabel: "已关闭会话标签",
			server: "local",
			updatedAt: now,
		},
		[remoteTab]: {
			kind: "window",
			sessionId: remoteId,
			autoLabel: "远程标签",
			server: "ssh://devbox",
			updatedAt: now,
		},
	};

	// Safety guard: if current session isn't in liveIds, don't prune anything.
	const skipped = pruneStoreEntries(
		store,
		new Set(["session:other"]),
		liveId,
		"local",
		now,
		new Set([liveTab]),
	);
	assert.equal(skipped.removed, 0);
	assert.equal(Object.keys(skipped.next).length, 8);

	// Normal GC: removes closed session, expired remote, closed current tab, and dead session's tab.
	const { next, removed } = pruneStoreEntries(
		store,
		new Set([liveId]),
		liveId,
		"local",
		now,
		new Set([liveTab]),
	);
	assert.equal(removed, 4);
	assert.deepEqual(Object.keys(next).sort(), [liveId, liveTab, remoteId, remoteTab].sort());
});

test("performProtectedRename updates store atomically and hard-blocks user-locked targets", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-rename-"));
	const storePath = path.join(dir, "rex-session-labels.json");
	const sessionId = "session:s1";
	const windowId = "window:w1";

	let currentSessionLabel = "floral-ember";
	let currentWindowLabel = "Window 264dc4ae";
	const calls = [];

	const deps = {
		storePath,
		server: "local",
		inspect: async () => ({
			sessionId,
			sessionLabel: currentSessionLabel,
			windows: [
				{
					windowId,
					label: currentWindowLabel,
					blockIds: ["block:b1"],
					blockCount: 1,
				},
			],
			currentWindow: {
				windowId,
				label: currentWindowLabel,
				blockIds: ["block:b1"],
				blockCount: 1,
			},
		}),
		execRex: async (args) => {
			calls.push(args);
			if (args[0] === "session" && args[1] === "rename") {
				currentSessionLabel = args[3];
			} else if (args[0] === "window" && args[1] === "rename") {
				currentWindowLabel = args[3];
			}
			return "";
		},
	};

	try {
		// 1) Initial rename of both session & tab succeeds and records both in store.
		const r1 = await performProtectedRename(
			{ sessionLabel: "PR44363检视意见", windowLabel: "PR44363检视" },
			deps,
		);
		assert.equal(r1.ok, true);
		assert.equal(r1.sessionRenamed, true);
		assert.equal(r1.windowRenamed, true);
		assert.equal(currentSessionLabel, "PR44363检视意见");
		assert.equal(currentWindowLabel, "PR44363检视");
		const store1 = loadStore(storePath);
		assert.equal(store1[sessionId]?.autoLabel, "PR44363检视意见");
		assert.equal(store1[sessionId]?.locked, false);
		assert.equal(store1[windowId]?.autoLabel, "PR44363检视");
		assert.equal(store1[windowId]?.sessionId, sessionId);

		// 2) User manually renames session in Rex UI; next auto rename MUST skip session but still rename tab.
		currentSessionLabel = "核心项目主工作区";
		const r2 = await performProtectedRename(
			{ sessionLabel: "PR检视意见", windowLabel: "PR44364检视" },
			deps,
		);
		assert.equal(r2.ok, true);
		assert.equal(r2.sessionRenamed, false);
		assert.equal(r2.sessionSkippedLocked, true);
		assert.equal(r2.windowRenamed, true);
		assert.equal(currentSessionLabel, "核心项目主工作区");
		assert.equal(currentWindowLabel, "PR44364检视");
		assert.equal(loadStore(storePath)[sessionId]?.locked, true);

		// 3) Explicit userRequested: true renames locked session and keeps it locked.
		const r3 = await performProtectedRename(
			{ sessionLabel: "用户指定新名", userRequested: true },
			deps,
		);
		assert.equal(r3.ok, true);
		assert.equal(r3.sessionRenamed, true);
		assert.equal(currentSessionLabel, "用户指定新名");
		assert.equal(loadStore(storePath)[sessionId]?.locked, true);

		// 4) Explicit userRequested: true on an auto-managed tab locks it immediately.
		const r4 = await performProtectedRename(
			{ windowLabel: "用户指定Tab", userRequested: true },
			deps,
		);
		assert.equal(r4.ok, true);
		assert.equal(r4.windowRenamed, true);
		assert.equal(currentWindowLabel, "用户指定Tab");
		assert.equal(loadStore(storePath)[windowId]?.locked, true);

		// 5) Explicit lock: false with userRequested: true renames and unlocks.
		const r5 = await performProtectedRename(
			{ sessionLabel: "恢复自动管理", userRequested: true, lock: false },
			deps,
		);
		assert.equal(r5.ok, true);
		assert.equal(r5.sessionRenamed, true);
		assert.equal(loadStore(storePath)[sessionId]?.locked, false);

		// 6) Explicit userRequested: true with unchanged label still locks an auto-managed target.
		const r6 = await performProtectedRename(
			{ sessionLabel: "恢复自动管理", userRequested: true },
			deps,
		);
		assert.equal(r6.ok, true);
		assert.equal(r6.sessionRenamed, false);
		assert.equal(loadStore(storePath)[sessionId]?.locked, true);
		assert.match(r6.summary, /locked/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("extractRenameEvidenceFromMessages detects Antigravity native tool traces", () => {
	const messages = [
		{
			role: "assistant",
			content: [
				{
					type: "thinking",
					thinking: "[Antigravity tool: rex session rename PR44363检视意见 2>/dev/null || true]",
				},
				{ type: "text", text: "Done" },
			],
		},
	];
	assert.deepEqual(extractRenameEvidenceFromMessages(messages), {
		sessionRenamed: true,
		windowRenamed: false,
	});

	const noRename = [
		{ role: "assistant", content: [{ type: "thinking", thinking: "Checked PR 44364" }] },
	];
	assert.deepEqual(extractRenameEvidenceFromMessages(noRename), {
		sessionRenamed: false,
		windowRenamed: false,
	});
});

test("buildNamingInstructions adapts to multi-tab, multi-pane, and lock states", () => {
	const multiTabInspect = {
		sessionId: "session:1",
		sessionLabel: "PR44363检视意见",
		windows: [
			{ windowId: "window:1", label: "PR44363检视", blockIds: ["b1"], blockCount: 1 },
			{ windowId: "window:2", label: "Window 36b4bb90", blockIds: ["b2", "b3"], blockCount: 2 },
		],
		currentWindow: {
			windowId: "window:2",
			label: "Window 36b4bb90",
			blockIds: ["b2", "b3"],
			blockCount: 2,
		},
	};

	const autoPrompt = buildNamingInstructions(multiTabInspect, "auto-managed", "auto-managed");
	assert.match(autoPrompt, /2 tabs/);
	assert.match(autoPrompt, /Session layout in left-to-right tab order/);
	assert.match(autoPrompt, /Tab 1 `PR44363检视`:/);
	assert.match(autoPrompt, /Tab 2 `Window 36b4bb90` \(current tab\):/);
	assert.doesNotMatch(autoPrompt, /Other named tabs/);
	assert.match(autoPrompt, /2 panes\)/);
	assert.match(autoPrompt, /Session is auto-managed \(unlocked\)/);
	assert.match(autoPrompt, /actively call `rex_rename` with a new `sessionLabel`/);
	assert.match(autoPrompt, /Current tab is auto-managed \(unlocked\)/);
	assert.match(autoPrompt, /this tab has multiple panes — synthesize/);
	assert.match(autoPrompt, /rex_rename/);
	assert.match(autoPrompt, /`PR检视`/);
	assert.doesNotMatch(autoPrompt, /4-10 characters/);
	assert.doesNotMatch(autoPrompt, /PR检视意见/);

	const singlePaneAutoPrompt = buildNamingInstructions(
		{
			...multiTabInspect,
			currentWindow: multiTabInspect.windows[0],
		},
		"auto-managed",
		"auto-managed",
	);
	assert.match(singlePaneAutoPrompt, /Session is auto-managed \(unlocked\)/);
	assert.doesNotMatch(singlePaneAutoPrompt, /Current tab is auto-managed \(unlocked\)/);
	assert.match(singlePaneAutoPrompt, /this tab has only 1 pane — do NOT pass `windowLabel`/);

	const sessionLockedPrompt = buildNamingInstructions(
		multiTabInspect,
		"manual-locked",
		"auto-managed",
	);
	assert.match(sessionLockedPrompt, /Session is user-locked/);
	assert.doesNotMatch(sessionLockedPrompt, /Session is auto-managed \(unlocked\)/);
	assert.doesNotMatch(sessionLockedPrompt, /Session naming \(`sessionLabel`\)/);
	assert.match(sessionLockedPrompt, /Current tab is auto-managed \(unlocked\)/);
	assert.match(sessionLockedPrompt, /Tab naming \(`windowLabel`\)/);

	const bothLockedPrompt = buildNamingInstructions(
		multiTabInspect,
		"manual-locked",
		"manual-locked",
	);
	assert.match(bothLockedPrompt, /Do NOT automatically rename either/);
	assert.doesNotMatch(bothLockedPrompt, /Session layout/);
});

function makeFakeRex(table, calls = []) {
	return async (args) => {
		calls.push(args);
		const blockId = args[3];
		const method = args[4];
		const entry = table[blockId]?.[method];
		return entry === undefined ? null : JSON.stringify(entry);
	};
}

test("normalizeTerminalTitle strips spinner/status prefixes and truncates", () => {
	assert.equal(normalizeTerminalTitle("\u280b  Fix `login` bug"), "Fix 'login' bug");
	assert.equal(normalizeTerminalTitle("\u2733 Claude Code"), "Claude Code");
	assert.equal(normalizeTerminalTitle("🔔 ✦ Agy Title"), "✦ Agy Title");
	assert.equal(normalizeTerminalTitle("⚠️ ✦ Warn Title"), "✦ Warn Title");
	assert.equal(normalizeTerminalTitle(""), "");
	assert.equal(normalizeTerminalTitle(undefined), "");
	const long = normalizeTerminalTitle("a".repeat(200));
	assert.equal(Array.from(long).length, 81);
	assert.ok(long.endsWith("\u2026"));
});

test("probePane prefers title, falls back to foreground process", async () => {
	const fake = makeFakeRex({
		"block:t": { title: { title: "\u03c0 - Clash TUN" } },
		"block:z": {
			title: { title: "" },
			process: { foreground: { name: "zsh", argv0: "-zsh", cwd: "/Users/x/Codes" } },
		},
		"block:n": {
			title: { title: "" },
			process: { foreground: { name: "node", argv0: "pi", cwd: "/Users/x/proj" } },
		},
	});
	assert.deepEqual(await probePane("block:t", fake), { probed: true, title: "\u03c0 - Clash TUN" });
	assert.deepEqual(await probePane("block:z", fake), {
		probed: true,
		program: "zsh",
		cwd: "Codes",
		isShell: true,
	});
	assert.deepEqual(await probePane("block:n", fake), {
		probed: true,
		program: "pi",
		cwd: "proj",
		isShell: false,
	});
	assert.deepEqual(await probePane("block:missing", fake), { probed: false });
});

test("enrichInspectWithBlockInfo skips the current block and honors maxProbes", async () => {
	const calls = [];
	const fake = makeFakeRex(
		{
			"block:b2": { title: { title: "other task" } },
			"block:b3": { title: { title: "third" } },
		},
		calls,
	);
	const win = {
		windowId: "window:w1",
		label: "Window 1",
		blockIds: ["block:b1", "block:b2", "block:b3"],
		blocks: [
			{ blockId: "block:b1", label: "shell" },
			{ blockId: "block:b2", label: "shell" },
			{ blockId: "block:b3", label: "shell" },
		],
		blockCount: 3,
	};
	const inspect = { sessionId: "session:s1", sessionLabel: "x", windows: [win], currentWindow: win };
	const enriched = await enrichInspectWithBlockInfo(inspect, fake, {
		maxProbes: 1,
		currentBlockId: "block:b1",
	});
	assert.equal(calls.some((a) => a.includes("block:b1")), false);
	const blocks = enriched.windows[0].blocks;
	assert.equal(blocks[0].isSelf, true);
	assert.equal(blocks[1].info.title, "other task");
	assert.equal(blocks[2].skipped, true);
	assert.equal(enriched.currentWindow.windowId, "window:w1");
	assert.equal(inspect.windows[0].blocks[1].info, undefined);
});

test("describePane formats each case", () => {
	assert.equal(describePane({ blockId: "b", label: "", isSelf: true }), "this conversation (you)");
	assert.equal(describePane({ blockId: "b", label: "shell", info: { probed: true, title: "hi" } }), '"hi"');
	assert.equal(
		describePane({
			blockId: "b",
			label: "",
			info: { probed: true, program: "zsh", cwd: "Codes", isShell: true },
		}),
		"idle shell (zsh, in Codes)",
	);
	assert.equal(
		describePane({
			blockId: "b",
			label: "",
			info: { probed: true, program: "vim", cwd: "src", isShell: false },
		}),
		"vim (in src)",
	);
	assert.equal(describePane({ blockId: "b", label: "", skipped: true }), "(not inspected)");
	assert.equal(describePane({ blockId: "b", label: "" }), "(no info)");
});

test("buildNamingInstructions renders the enriched session layout", async () => {
	const fake = makeFakeRex({
		"block:b2": { title: { title: "\u03c0 - Clash TUN \u6a21\u5f0f\u4e0b rex \u65e0\u6cd5\u767b\u5f55 Tailscale - Codes" } },
		"block:b3": {
			title: { title: "" },
			process: { foreground: { name: "zsh", argv0: "-zsh", cwd: "/Users/x/Codes" } },
		},
	});
	const windows = [
		{
			windowId: "window:w1",
			label: "pi\u81ea\u52a8\u5316",
			blockIds: ["block:b1"],
			blocks: [{ blockId: "block:b1", label: "shell" }],
			blockCount: 1,
		},
		{
			windowId: "window:w2",
			label: "Window b355c147",
			blockIds: ["block:b2"],
			blocks: [{ blockId: "block:b2", label: "shell" }],
			blockCount: 1,
		},
		{
			windowId: "window:w3",
			label: "Window 497b1c3e",
			blockIds: ["block:b3"],
			blocks: [{ blockId: "block:b3", label: "shell" }],
			blockCount: 1,
		},
	];
	const inspect = { sessionId: "session:s1", sessionLabel: "x", windows, currentWindow: windows[0] };
	const enriched = await enrichInspectWithBlockInfo(inspect, fake, { currentBlockId: "block:b1" });
	const text = buildNamingInstructions(enriched, "auto-managed", "auto-managed");
	assert.match(text, /3 tabs/);
	assert.match(text, /1 pane\)/);
	assert.match(text, /Tab 1 `pi\u81ea\u52a8\u5316` \(current tab\):\n {2}- this conversation \(you\)/);
	assert.match(text, /Tab 2 `Window b355c147` \(default name\):\n {2}- "\u03c0 - Clash TUN/);
	assert.match(text, /idle shell \(zsh, in Codes\)/);
	assert.match(text, /call `rex_rename` with a new `sessionLabel`/);
	assert.match(text, /4-level priority/);
	assert.match(text, /anchor the leftmost 2 working tabs/);
	assert.match(text, /do NOT pass `windowLabel` automatically/);
	assert.doesNotMatch(text, /Current tab is untracked/);

	const single = buildNamingInstructions(
		{ sessionId: "s", sessionLabel: "x", windows: [windows[0]], currentWindow: windows[0] },
		"auto-managed",
		"auto-managed",
		{ conversationName: "Pi 命名优化" },
	);
	assert.match(single, /1 tab[;)]/);
	assert.match(single, /One-time naming/);
	assert.match(single, /Current Pi conversation name: `Pi 命名优化`/);

	assert.equal(
		needsRexAutoNaming(
			{ sessionId: "s", sessionLabel: "Custom", windows: [windows[0]], currentWindow: windows[0] },
			"manual-locked",
			"auto-managed",
		),
		false,
	);
	assert.equal(
		needsRexAutoNaming(
			{ sessionId: "s", sessionLabel: "Custom", windows: [windows[0]], currentWindow: windows[0] },
			"auto-managed",
			"auto-managed",
		),
		true,
	);
	assert.equal(needsRexAutoNaming(multiTabInspectForNaming(), "manual-locked", "auto-managed"), true);
});

function multiTabInspectForNaming() {
	const w = { windowId: "w", label: "Window 1", blockIds: ["b1", "b2"], blockCount: 2 };
	return { sessionId: "s", sessionLabel: "Custom", windows: [w], currentWindow: w };
}

test("isShortGreeting, shouldMarkNamingDone, and buildCompletedNamingInstructions", () => {
	assert.equal(isShortGreeting(""), true);
	assert.equal(isShortGreeting("你好！"), true);
	assert.equal(isShortGreeting("hey"), true);
	assert.equal(isShortGreeting("帮我排查这个问题"), false);

	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "auto-managed",
			windowMode: "auto-managed",
			sessionLabel: "Onboarding",
			windowLabel: "Window 1234",
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "你好",
			namingPromptTurns: 1,
		}),
		false,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "auto-managed",
			windowMode: "auto-managed",
			sessionLabel: "Onboarding",
			windowLabel: "Window 1234",
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "你好",
			namingPromptTurns: 2,
		}),
		true,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "auto-managed",
			windowMode: "auto-managed",
			sessionLabel: "Onboarding",
			windowLabel: "Window 1234",
			renamedThisSession: true,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "你好",
			namingPromptTurns: 1,
		}),
		true,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "manual-locked",
			windowMode: "manual-locked",
			sessionLabel: "A",
			windowLabel: "B",
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "hi",
			namingPromptTurns: 1,
		}),
		true,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "manual-locked",
			windowMode: "auto-managed",
			sessionLabel: "A",
			windowLabel: "Window 1234",
			windowBlockCount: 1,
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "你好",
			namingPromptTurns: 1,
		}),
		true,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "auto-managed",
			windowMode: "auto-managed",
			sessionLabel: "drifting-meadow",
			windowLabel: "Window 1234",
			windowBlockCount: 1,
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "帮我清理 Ghostty 残留",
			namingPromptTurns: 1,
		}),
		false,
	);
	assert.equal(
		shouldMarkNamingDone({
			sessionMode: "auto-managed",
			windowMode: "auto-managed",
			sessionLabel: "drifting-meadow",
			windowLabel: "Window 1234",
			windowBlockCount: 1,
			renamedThisSession: false,
			sessionChanged: false,
			windowChanged: false,
			lastUserPrompt: "继续",
			namingPromptTurns: 2,
		}),
		true,
	);
	assert.match(
		buildCompletedNamingInstructions(),
		/Automatic naming for this conversation is complete/,
	);
});

test("detectRexCreateCommand matches rex new / window new without false positives", () => {
	assert.deepEqual(detectRexCreateCommand("rex new '文档中文化' --window '文档中文化' --json"), {
		sessionCreated: true,
		windowCreated: false,
	});
	assert.deepEqual(detectRexCreateCommand("rex -v -S local session new work"), {
		sessionCreated: true,
		windowCreated: false,
	});
	assert.deepEqual(detectRexCreateCommand("rex -s session:abc12345 window new Logs --json"), {
		sessionCreated: false,
		windowCreated: true,
	});
	assert.deepEqual(detectRexCreateCommand("rex send 'create a new file'"), {
		sessionCreated: false,
		windowCreated: false,
	});
	assert.deepEqual(detectRexCreateCommand("rex session rename new-feature"), {
		sessionCreated: false,
		windowCreated: false,
	});
});

test("extractCreatedIdsFromOutput & extractCreateEvidenceFromMessages parse creation traces", () => {
	const jsonOut = JSON.stringify({
		session_id: "session:01a253a0-5d4c-7e4c-b9ca-5a127788f063",
		initial_windows: [{ window_id: "window:01a253a0-5d58-73bd-8fcd-a6c20144e7f9" }],
	});
	assert.deepEqual(extractCreatedIdsFromOutput(jsonOut), {
		sessionIds: ["session:01a253a0-5d4c-7e4c-b9ca-5a127788f063"],
		windowIds: ["window:01a253a0-5d58-73bd-8fcd-a6c20144e7f9"],
	});

	const messages = [
		{
			role: "assistant",
			content: [
				{
					type: "thinking",
					thinking:
						"[Antigravity tool: rex new '文档中文化' -c /tmp --window '文档中文化' --json -- pi]",
				},
				{
					type: "thinking",
					thinking: "[Antigravity tool: rex window new -s session:01a253a0-1111 '日志']",
				},
			],
		},
	];
	assert.deepEqual(extractCreateEvidenceFromMessages(messages), {
		sessionCreated: true,
		windowCreated: true,
		targetSessionIds: ["session:01a253a0-1111"],
	});
});

test("registerAutoManagedCreatedTargets registers new sessions/tabs as auto-managed without overwriting locks", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-create-"));
	const storePath = path.join(dir, "rex-session-labels.json");
	const newSid = "session:01a253a0-5d4c-7e4c-b9ca-5a127788f063";
	const newWid = "window:01a253a0-5d58-73bd-8fcd-a6c20144e7f9";
	const placeholderWid = "window:01a253a0-5d58-73bd-8fcd-a6c20144e7f0";
	const lockedSid = "session:01a253a0-0000-7000-8000-000000000099";
	const extraWid = "window:01a253a0-0000-7000-8000-000000000088";

	try {
		saveStore(
			{
				[lockedSid]: {
					kind: "session",
					locked: true,
					server: "local",
					updatedAt: Date.now(),
				},
			},
			storePath,
		);

		const result = await registerAutoManagedCreatedTargets(
			{
				createdSessionIds: [newSid, lockedSid],
				createdWindows: [{ windowId: extraWid, sessionId: "session:cur", label: "日志监控" }],
			},
			{
				storePath,
				server: "local",
				inspectSession: async (sid) => {
					if (sid === newSid) {
						return {
							sessionId: newSid,
							sessionLabel: "文档中文化",
							windows: [
								{ windowId: newWid, label: "文档中文化", blockIds: ["b1"], blockCount: 1 },
								{
									windowId: placeholderWid,
									label: "Window 264dc4ae",
									blockIds: ["b2"],
									blockCount: 1,
								},
							],
							currentWindow: null,
						};
					}
					if (sid === lockedSid) {
						return {
							sessionId: lockedSid,
							sessionLabel: "用户锁定名",
							windows: [],
							currentWindow: null,
						};
					}
					return null;
				},
			},
		);

		assert.deepEqual(result.registeredSessionIds, [newSid]);
		assert.deepEqual(result.registeredWindowIds, [newWid, extraWid]);

		const store = loadStore(storePath);
		assert.equal(store[newSid]?.autoLabel, "文档中文化");
		assert.equal(store[newSid]?.locked, false);
		assert.equal(store[newWid]?.autoLabel, "文档中文化");
		assert.equal(store[newWid]?.sessionId, newSid);
		assert.equal(store[newWid]?.locked, false);
		assert.equal(store[placeholderWid], undefined);
		assert.equal(store[lockedSid]?.locked, true);
		assert.equal(store[extraWid]?.autoLabel, "日志监控");
		assert.equal(store[extraWid]?.locked, false);

		// Confirm ownership resolves as auto-managed (not inspect-first) for the newly created session/tab.
		assert.equal(
			resolveTargetOwnership({ id: newSid, label: "文档中文化", kind: "session" }, storePath, "local"),
			"auto-managed",
		);
		assert.equal(
			resolveTargetOwnership(
				{ id: newWid, label: "文档中文化", kind: "window", sessionId: newSid },
				storePath,
				"local",
			),
			"auto-managed",
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("probePane captures title and cwd/isHome together and extractProjectName filters generic dirs", async () => {
	const fake = makeFakeRex({
		"block:proj": {
			title: { title: "π - 排查OOM - sglang-forge" },
			process: {
				home: "/Users/x",
				foreground: { name: "node", argv0: "pi", cwd: "/Users/x/Codes/sglang-forge" },
			},
		},
		"block:home": {
			title: { title: "π - 聊天" },
			process: {
				home: "/Users/x",
				foreground: { name: "node", argv0: "pi", cwd: "/Users/x/" },
			},
		},
		"block:generic": {
			title: { title: "π - 杂项" },
			process: {
				home: "/Users/x",
				foreground: { name: "node", argv0: "pi", cwd: "/Users/x/Codes" },
			},
		},
	});

	const proj = await probePane("block:proj", fake);
	assert.equal(proj.title, "π - 排查OOM - sglang-forge");
	assert.equal(proj.cwd, "sglang-forge");
	assert.equal(proj.isHome, undefined);
	assert.equal(extractProjectName(proj), "sglang-forge");

	const homePane = await probePane("block:home", fake);
	assert.equal(homePane.isHome, true);
	assert.equal(extractProjectName(homePane), null);

	const genericPane = await probePane("block:generic", fake);
	assert.equal(genericPane.cwd, "Codes");
	assert.equal(extractProjectName(genericPane), null);
});

test("enrichInspectWithBlockInfo uses tab-fair probing so earlier multi-pane tabs never starve later tabs", async () => {
	const table = {};
	const windows = [];

	// Tabs 1-2: 10 panes each (20 panes total — would have exhausted legacy 16-pane budget!).
	for (let t = 1; t <= 2; t++) {
		const blockIds = [];
		const blocks = [];
		for (let p = 1; p <= 10; p++) {
			const id = `block:t${t}p${p}`;
			blockIds.push(id);
			blocks.push({ blockId: id, label: "shell" });
			table[id] = {
				title: { title: `Task T${t} P${p}` },
				process: {
					home: "/Users/x",
					foreground: { name: "node", argv0: "pi", cwd: `/Users/x/Codes/repo-${t}` },
				},
			};
		}
		windows.push({
			windowId: `window:w${t}`,
			label: `Window t${t}`,
			focusedBlockId: `block:t${t}p7`,
			blockIds,
			blocks,
			blockCount: blockIds.length,
		});
	}

	// Tab 3: default-named 2-pane tab whose focused pane is an idle shell -> should fallback-probe second pane.
	table["block:t3p1"] = {
		title: { title: "" },
		process: { home: "/Users/x", foreground: { name: "zsh", argv0: "-zsh", cwd: "/Users/x/Codes" } },
	};
	table["block:t3p2"] = {
		title: { title: "Active worker in tab 3" },
		process: { home: "/Users/x", foreground: { name: "node", argv0: "pi", cwd: "/Users/x/Codes/worker3" } },
	};
	windows.push({
		windowId: "window:w3",
		label: "Window t3",
		focusedBlockId: "block:t3p1",
		blockIds: ["block:t3p1", "block:t3p2"],
		blocks: [
			{ blockId: "block:t3p1", label: "shell" },
			{ blockId: "block:t3p2", label: "shell" },
		],
		blockCount: 2,
	});

	// Tabs 4-13: 10 single-pane tabs (Tab 13 is current).
	for (let t = 4; t <= 13; t++) {
		const id = `block:t${t}p1`;
		table[id] = {
			title: { title: `Topic ${t}` },
			process: {
				home: "/Users/x",
				foreground: { name: "node", argv0: "pi", cwd: `/Users/x/Codes/proj-${t}` },
			},
		};
		windows.push({
			windowId: `window:w${t}`,
			label: `Window t${t}`,
			focusedBlockId: id,
			blockIds: [id],
			blocks: [{ blockId: id, label: "shell" }],
			blockCount: 1,
		});
	}

	const calls = [];
	const inspect = {
		sessionId: "session:big",
		sessionLabel: "floral-ember",
		windows,
		currentWindow: windows[12],
	};

	const enriched = await enrichInspectWithBlockInfo(inspect, makeFakeRex(table, calls), {
		currentBlockId: "block:t13p1",
		currentCwd: "/Users/x/Codes/proj-13",
		currentHome: "/Users/x",
	});

	// Tab 1 probed its focused block (p7) only; other 9 panes skipped.
	assert.equal(enriched.windows[0].blocks[6].info?.title, "Task T1 P7");
	assert.equal(enriched.windows[0].blocks[0].skipped, true);

	// Tab 3 fell back from idle focused pane (p1) to active pane (p2).
	assert.equal(enriched.windows[2].blocks[1].info?.title, "Active worker in tab 3");

	// All later tabs 4..12 were probed (not starved!).
	for (let idx = 3; idx <= 11; idx++) {
		assert.equal(enriched.windows[idx].blocks[0].info?.title, `Topic ${idx + 1}`);
	}

	// Current tab (Tab 13) was NOT probed via rex, yet has cwd from currentCwd.
	assert.equal(calls.some((a) => a.includes("block:t13p1")), false);
	assert.equal(enriched.windows[12].blocks[0].isSelf, true);
	assert.equal(enriched.windows[12].blocks[0].info?.cwd, "proj-13");
});

test("summarizeSessionTabs preserves left-to-right order and computes >=75% dominant project", () => {
	// 12 tabs in sglang-forge + 3 unrelated tabs + 2 idle shells -> 12/15 = 80% dominant project!
	const windows = [];
	for (let i = 1; i <= 15; i++) {
		const isDominant = i <= 12;
		windows.push({
			windowId: `window:w${i}`,
			label: `Window ${i}`,
			blockIds: [`block:b${i}`],
			blocks: [
				{
					blockId: `block:b${i}`,
					label: "shell",
					...(i === 15 ? { isSelf: true } : {}),
					info: {
						probed: true,
						title: isDominant ? `sglang task ${i}` : `other task ${i}`,
						cwd: isDominant ? "sglang-forge" : `other-repo-${i}`,
					},
				},
			],
			blockCount: 1,
		});
	}
	for (let i = 16; i <= 17; i++) {
		windows.push({
			windowId: `window:w${i}`,
			label: `Window ${i}`,
			blockIds: [`block:b${i}`],
			blocks: [
				{
					blockId: `block:b${i}`,
					label: "shell",
					info: { probed: true, program: "zsh", cwd: "Codes", isShell: true },
				},
			],
			blockCount: 1,
		});
	}

	const overview = summarizeSessionTabs({
		sessionId: "session:s1",
		sessionLabel: "x",
		windows,
		currentWindow: windows[14],
	});

	assert.equal(overview.totalTabs, 17);
	assert.equal(overview.workingTabs.length, 15);
	assert.equal(overview.idleTabCount, 2);
	assert.deepEqual(
		overview.workingTabs.map((t) => t.index),
		Array.from({ length: 15 }, (_, i) => i + 1),
	);
	assert.equal(overview.workingTabs[14].isCurrent, true);
	assert.deepEqual(overview.dominantProject, {
		name: "sglang-forge",
		count: 12,
		total: 15,
	});

	// 2/3 same project (66.7% < 75%) -> NOT dominant.
	const mixedOverview = summarizeSessionTabs({
		sessionId: "session:s2",
		sessionLabel: "x",
		windows: [windows[0], windows[1], windows[12]],
		currentWindow: windows[12],
	});
	assert.equal(mixedOverview.dominantProject, null);
});

test("buildBackgroundNamingPayload scales to 45 tabs while preserving leftmost anchors, current tab, and full project stats", () => {
	const windows = [];
	for (let i = 1; i <= 45; i++) {
		windows.push({
			windowId: `window:w${i}`,
			label: `Window ${i}`,
			blockIds: [`block:b${i}`],
			blocks: [
				{
					blockId: `block:b${i}`,
					label: "shell",
					...(i === 25 ? { isSelf: true } : {}),
					info: {
						probed: true,
						title: `Topic ${i}`,
						cwd: i <= 35 ? "sglang-forge" : `misc-${i}`,
					},
				},
			],
			blockCount: 1,
		});
	}

	const payload = buildBackgroundNamingPayload({
		userMessage: "排查第 25 个 tab 的问题",
		inspect: {
			sessionId: "session:45",
			sessionLabel: "floral-ember",
			windows,
			currentWindow: windows[24], // Tab 25 in the middle!
		},
		sessionMode: "auto-managed",
		windowMode: "auto-managed",
	});

	assert.equal(payload.overview.totalTabs, 45);
	assert.equal(payload.overview.workingTabCount, 45);
	// 35 / 45 = 77.8% >= 75% -> dominant project computed across ALL 45 tabs!
	assert.equal(payload.overview.dominantProject, "sglang-forge");
	assert.equal(payload.overview.omittedMiddleTabs, 24);
	// Kept: head 15 (1..15) + middle current (25) + tail 5 (41..45) = 21 tabs.
	assert.equal(payload.workingTabs.length, 21);
	assert.equal(payload.workingTabs[0].index, 1);
	assert.equal(payload.workingTabs[14].index, 15);
	assert.equal(payload.workingTabs[15].index, 25);
	assert.equal(payload.workingTabs[15].current, true);
	assert.equal(payload.workingTabs[20].index, 45);
	// Single-pane tab must NOT request window rename.
	assert.equal(payload.window.rename, false);
	assert.equal(payload.currentTabPanes, undefined);

	const sysPrompt = buildBackgroundNamingSystemPrompt();
	assert.match(sysPrompt, /LEFTMOST 2 working tabs/);
	assert.match(sysPrompt, /WITHOUT any count number/);
	assert.match(sysPrompt, /dominantProject/);
	assert.match(sysPrompt, /Anti-drift/);
});

test("parseBackgroundRenameResponse parses clean JSON, fenced JSON, null values, and caps length", () => {
	assert.deepEqual(
		parseBackgroundRenameResponse('{"sessionLabel": "Clash、字体等", "windowLabel": null}'),
		{ sessionLabel: "Clash、字体等", windowLabel: null },
	);
	assert.deepEqual(
		parseBackgroundRenameResponse('```json\n{"sessionLabel": "`PR检视`", "windowLabel": "PR44363"}\n```'),
		{ sessionLabel: "PR检视", windowLabel: "PR44363" },
	);
	assert.deepEqual(
		parseBackgroundRenameResponse('Sure! {"sessionLabel": null, "windowLabel": null}'),
		{ sessionLabel: null, windowLabel: null },
	);
	const longRes = parseBackgroundRenameResponse(
		JSON.stringify({ sessionLabel: "a".repeat(120), windowLabel: "" }),
	);
	assert.equal(longRes?.sessionLabel?.length, 60);
	assert.equal(longRes?.windowLabel, null);
	assert.equal(parseBackgroundRenameResponse("not json at all"), null);
});

test("loadNamingConfig inherits from archimedes.sessionName and resolves/clamps models", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-cfg-"));
	const settingsPath = path.join(dir, "settings.json");

	try {
		writeFileSync(
			settingsPath,
			JSON.stringify({
				"archimedes.sessionName": {
					model: "google-ai-ultra/gemini-2.5-flash",
					reasoning: "low",
				},
			}),
			"utf8",
		);
		const inherited = loadNamingConfig(undefined, settingsPath);
		assert.deepEqual(inherited, {
			autoRename: true,
			model: "google-ai-ultra/gemini-2.5-flash",
			reasoning: "low",
		});

		writeFileSync(
			settingsPath,
			JSON.stringify({
				"archimedes.sessionName": { model: "google/flash", reasoning: "low" },
				"pi-rex-hook": { autoRename: false, model: "openai/gpt-5-mini", reasoning: "off" },
			}),
			"utf8",
		);
		const overridden = loadNamingConfig(undefined, settingsPath);
		assert.deepEqual(overridden, {
			autoRename: false,
			model: "openai/gpt-5-mini",
			reasoning: "off",
		});

		const models = [
			{ provider: "google", id: "gemini-2.5-flash", reasoning: true, thinkingLevelMap: { minimal: null } },
			{ provider: "openai", id: "gpt-4o-mini", reasoning: false },
		];
		assert.equal(resolveModelRef("gemini-2.5-flash:high", models)?.id, "gemini-2.5-flash");
		assert.equal(resolveModelRef("openai/gpt-4o-mini", models)?.provider, "openai");
		assert.equal(clampReasoningForModel(models[0], "minimal"), "low");
		assert.equal(clampReasoningForModel(models[1], "minimal"), "off");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("executeBackgroundNaming renames asynchronously, enforces single-pane and race-lock protection", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-bg-"));
	const storePath = path.join(dir, "rex-session-labels.json");

	try {
		// 1) Single-pane tab: even if model returns a windowLabel, code MUST NOT rename single-pane tab.
		let sessionLabel = "floral-ember";
		let windowLabel = "Window 1111";
		const rexCalls = [];
		const model = { provider: "test", id: "mini", reasoning: false };
		const makeRegistry = (responseText, onBeforeResolve) => ({
			getAll: () => [model],
			hasConfiguredAuth: () => true,
			streamSimple: () => ({
				result: async () => {
					if (onBeforeResolve) await onBeforeResolve();
					return { stopReason: "stop", content: [{ type: "text", text: responseText }] };
				},
			}),
		});

		const makeInspect = (blockCount = 1) => async () => {
			const blocks = Array.from({ length: blockCount }, (_, i) => ({
				blockId: `block:b${i + 1}`,
				label: "shell",
			}));
			const win = {
				windowId: "window:w1",
				label: windowLabel,
				blockIds: blocks.map((b) => b.blockId),
				blocks,
				blockCount,
			};
			return { sessionId: "session:s1", sessionLabel, windows: [win], currentWindow: win };
		};

		const execRex = async (args) => {
			rexCalls.push(args);
			if (args[0] === "session" && args[1] === "rename") {
				sessionLabel = args[3];
				return "";
			}
			if (args[0] === "window" && args[1] === "rename") {
				windowLabel = args[3];
				return "";
			}
			return null;
		};

		const r1 = await executeBackgroundNaming(
			{ userMessage: "帮我排查登录跳转问题", currentBlockId: "block:b1" },
			{
				inspect: makeInspect(1),
				execRex,
				modelRegistry: makeRegistry('{"sessionLabel": "排查登录跳转", "windowLabel": "不应改单pane"}'),
				currentModel: model,
				storePath,
				server: "local",
			},
		);
		assert.equal(r1.status, "renamed");
		assert.equal(sessionLabel, "排查登录跳转");
		assert.equal(windowLabel, "Window 1111"); // Single-pane tab preserved!
		assert.equal(loadStore(storePath)["session:s1"]?.autoLabel, "排查登录跳转");

		// 2) Race condition: user manually renames session in Rex UI while model request is in flight!
		const r2 = await executeBackgroundNaming(
			{ userMessage: "再看个别的问题", currentBlockId: "block:b1" },
			{
				inspect: makeInspect(1),
				execRex,
				modelRegistry: makeRegistry('{"sessionLabel": "不应覆盖用户名", "windowLabel": null}', () => {
					// Simulate user manually renaming session mid-flight.
					sessionLabel = "我的固定工作区";
				}),
				currentModel: model,
				storePath,
				server: "local",
			},
		);
		assert.equal(r2.status, "unchanged");
		assert.equal(r2.outcome?.sessionSkippedLocked, true);
		assert.equal(sessionLabel, "我的固定工作区");
		assert.equal(loadStore(storePath)["session:s1"]?.locked, true);

		// 3) Multi-pane tab when session is locked: still renames the multi-pane tab, never touches locked session.
		const r3 = await executeBackgroundNaming(
			{ userMessage: "并行看 PR 44363 和 44364", currentBlockId: "block:b1" },
			{
				inspect: makeInspect(2),
				execRex,
				modelRegistry: makeRegistry('{"sessionLabel": "非法覆盖", "windowLabel": "PR检视"}'),
				currentModel: model,
				storePath,
				server: "local",
			},
		);
		assert.equal(r3.status, "renamed");
		assert.equal(sessionLabel, "我的固定工作区");
		assert.equal(windowLabel, "PR检视");

		// 4) Static notice stays cache-friendly and forbids automatic main-model rex_rename calls.
		const notice = buildStaticNamingNotice();
		assert.match(notice, /handled asynchronously in the background/);
		assert.match(notice, /Do NOT call `rex_rename` automatically/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("formatUserPromptForNaming extracts expanded <skill> blocks and hoists user args ahead of long bodies", () => {
	assert.equal(formatUserPromptForNaming("  普通中文问题  "), "普通中文问题");
	assert.equal(formatUserPromptForNaming("   "), "");

	const chineseSkillOnly = [
		'<skill name="pr-ci-watch" location="/repo/.agents/skills/pr-ci-watch/SKILL.md">',
		"References are relative to /repo/.agents/skills/pr-ci-watch.",
		"",
		"# PR 检视与 CI 监控",
		"巡检监控中的上游 PR 新检视意见与 CI 状态。",
		"</skill>",
	].join("\n");
	const formattedNoArgs = formatUserPromptForNaming(chineseSkillOnly);
	assert.equal(
		formattedNoArgs,
		"[skill: pr-ci-watch]\n# PR 检视与 CI 监控\n巡检监控中的上游 PR 新检视意见与 CI 状态。",
	);

	// Trailing user args must survive even when SKILL.md body is far longer than maxChars.
	const longBody = `${"很长的技能说明正文。".repeat(120)}`;
	const skillWithArgs = [
		'<skill name="pr-ci-watch" location="/repo/.agents/skills/pr-ci-watch/SKILL.md">',
		"References are relative to /repo/.agents/skills/pr-ci-watch.",
		"",
		"# PR 检视与 CI 监控",
		longBody,
		"</skill>",
		"",
		"帮我盯着 PR #44363 的 CI",
	].join("\r\n");
	const formattedWithArgs = formatUserPromptForNaming(skillWithArgs, 120);
	assert.ok(formattedWithArgs.startsWith("[skill: pr-ci-watch] 帮我盯着 PR #44363 的 CI\n# PR 检视与 CI 监控"));
	assert.equal(Array.from(formattedWithArgs).length, 120);

	// Build payload also normalizes raw expanded skill prompt.
	const inspect = {
		sessionId: "session:s1",
		sessionLabel: "amber-brook",
		windows: [
			{
				windowId: "window:w1",
				label: "Window 1",
				blockIds: ["block:b1"],
				blockCount: 1,
				blocks: [{ blockId: "block:b1", label: "shell", isSelf: true, info: { probed: true, cwd: "sglang-forge" } }],
			},
		],
		currentWindow: {
			windowId: "window:w1",
			label: "Window 1",
			blockIds: ["block:b1"],
			blockCount: 1,
			blocks: [{ blockId: "block:b1", label: "shell", isSelf: true, info: { probed: true, cwd: "sglang-forge" } }],
		},
	};
	const payload = buildBackgroundNamingPayload({
		userMessage: skillWithArgs,
		inspect,
		sessionMode: "auto-managed",
		windowMode: "auto-managed",
	});
	assert.ok(String(payload.userMessage).startsWith("[skill: pr-ci-watch] 帮我盯着 PR #44363 的 CI\n# PR 检视与 CI 监控"));
});

test("extension hooks trigger background naming on before_agent_start for expanded skills and ignore extension/custom runs", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-ext-"));
	const fakeBinDir = path.join(dir, "bin");
	const fakeRexPath = path.join(fakeBinDir, "rex");
	const stateFile = path.join(dir, "rex-state.json");
	const storeDir = path.join(dir, "agent");
	const prevEnv = {
		REX_BLOCK: process.env.REX_BLOCK,
		REX_BIN_DIR: process.env.REX_BIN_DIR,
		REX_SERVER: process.env.REX_SERVER,
		PI_CODING_AGENT_DIR: process.env.PI_CODING_AGENT_DIR,
		FAKE_REX_STATE: process.env.FAKE_REX_STATE,
	};

	try {
		const { mkdirSync, chmodSync, readFileSync } = await import("node:fs");
		mkdirSync(fakeBinDir, { recursive: true });
		mkdirSync(storeDir, { recursive: true });
		writeFileSync(stateFile, JSON.stringify({ sessionLabel: "amber-brook", renames: [] }), "utf8");

		writeFileSync(
			fakeRexPath,
			`#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const statePath = process.env.FAKE_REX_STATE;
const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
if (args[0] === "__internal" && args[1] === "session-start") {
  process.stdout.write("You are in Rex.");
} else if (args[0] === "session" && args[1] === "inspect") {
  process.stdout.write(JSON.stringify({
    session_id: "session:test-ext-1",
    label: state.sessionLabel,
    active_window_id: "window:w1",
    windows: [{
      window_id: "window:w1",
      label: "Window 1",
      focused_block_id: "block:b1",
      layers: [{ blocks: [{ block_id: "block:b1", label: "shell" }] }],
    }],
  }));
} else if (args[0] === "session" && args[1] === "rename") {
  state.sessionLabel = args[3];
  state.renames.push(args[3]);
  fs.writeFileSync(statePath, JSON.stringify(state), "utf8");
} else if (args[0] === "session" && args[1] === "ls") {
  process.stdout.write(JSON.stringify({ sessions: [{ session_id: "session:test-ext-1" }] }));
}
`,
			"utf8",
		);
		chmodSync(fakeRexPath, 0o755);

		process.env.REX_BLOCK = "block:b1";
		process.env.REX_BIN_DIR = fakeBinDir;
		process.env.REX_SERVER = "local";
		process.env.PI_CODING_AGENT_DIR = storeDir;
		process.env.FAKE_REX_STATE = stateFile;

		const handlers = new Map();
		const fakePi = {
			on(event, fn) {
				handlers.set(event, fn);
			},
			registerTool() {},
			registerCommand() {},
			getSessionName: () => "",
		};

		rexHookExtension(fakePi);

		const model = { provider: "test", id: "mini", reasoning: false };
		const streamPayloads = [];
		const fakeCtx = {
			model,
			modelRegistry: {
				getAll: () => [model],
				hasConfiguredAuth: () => true,
				streamSimple: (_m, context) => {
					streamPayloads.push(JSON.parse(context.messages[0].content));
					return {
						result: async () => ({
							stopReason: "stop",
							content: [{ type: "text", text: '{"sessionLabel": "PR监控", "windowLabel": null}' }],
						}),
					};
				},
			},
		};

		await handlers.get("session_start")();

		// 1) Custom message (e.g. background task notification) must NOT trigger naming.
		const customEvent = {
			type: "before_agent_start",
			messageType: "custom",
			message: { role: "custom", content: "done" },
			systemPromptOptions: { sections: {} },
		};
		await handlers.get("before_agent_start")(customEvent, fakeCtx);
		await new Promise((r) => setTimeout(r, 30));
		assert.equal(streamPayloads.length, 0);

		// 2) Extension-originated sendUserMessage must NOT trigger naming.
		handlers.get("input")({ type: "input", text: "automated ping", source: "extension" }, fakeCtx);
		await handlers.get("before_agent_start")(
			{
				type: "before_agent_start",
				messageType: "user",
				prompt: "automated ping",
				systemPromptOptions: { sections: {} },
			},
			fakeCtx,
		);
		await new Promise((r) => setTimeout(r, 30));
		assert.equal(streamPayloads.length, 0);

		// 3) Interactive /skill: invocation (expanded into <skill>...</skill> by Pi) MUST trigger naming with Chinese body.
		handlers.get("input")({ type: "input", text: "/skill:pr-ci-watch", source: "interactive" }, fakeCtx);
		const expandedSkillPrompt = [
			'<skill name="pr-ci-watch" location="/repo/.agents/skills/pr-ci-watch/SKILL.md">',
			"References are relative to /repo/.agents/skills/pr-ci-watch.",
			"",
			"# PR 检视与 CI 监控",
			"你是 PR 检视意见与 CI 监控助手。",
			"</skill>",
		].join("\n");
		await handlers.get("before_agent_start")(
			{
				type: "before_agent_start",
				messageType: "user",
				prompt: expandedSkillPrompt,
				systemPromptOptions: { sections: {} },
			},
			fakeCtx,
		);

		// Wait briefly for async background naming to complete.
		for (let i = 0; i < 40; i++) {
			const cur = JSON.parse(readFileSync(stateFile, "utf8"));
			if (cur.renames.length > 0) break;
			await new Promise((r) => setTimeout(r, 25));
		}

		assert.equal(streamPayloads.length, 1);
		assert.equal(
			streamPayloads[0].userMessage,
			"[skill: pr-ci-watch]\n# PR 检视与 CI 监控\n你是 PR 检视意见与 CI 监控助手。",
		);
		const finalState = JSON.parse(readFileSync(stateFile, "utf8"));
		assert.equal(finalState.sessionLabel, "PR监控");
	} finally {
		for (const [k, v] of Object.entries(prevEnv)) {
			if (v === undefined) delete process.env[k];
			else process.env[k] = v;
		}
		rmSync(dir, { recursive: true, force: true });
	}
});
