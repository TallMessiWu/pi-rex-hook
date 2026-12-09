import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
	buildCompletedNamingInstructions,
	buildNamingInstructions,
	describePane,
	detectRexCreateCommand,
	enrichInspectWithBlockInfo,
	extractCreateEvidenceFromMessages,
	extractCreatedIdsFromOutput,
	extractRenameEvidenceFromMessages,
	isBuiltinPlaceholder,
	isBuiltinWindowPlaceholder,
	isRexRandomSessionLabel,
	isShortGreeting,
	loadStore,
	needsRexAutoNaming,
	normalizeTerminalTitle,
	parseSessionInspect,
	performProtectedRename,
	probePane,
	pruneStoreEntries,
	registerAutoManagedCreatedTargets,
	resolveOwnership,
	resolveTargetOwnership,
	sanitizeLabel,
	saveStore,
	shouldMarkNamingDone,
	stripDefaultNamingParagraph,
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
	assert.match(autoPrompt, /Session layout/);
	assert.match(autoPrompt, /Tab `PR44363检视`:/);
	assert.match(autoPrompt, /Tab `Window 36b4bb90` \(current tab\):/);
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
	assert.match(text, /Tab `pi\u81ea\u52a8\u5316` \(current tab\):\n {2}- this conversation \(you\)/);
	assert.match(text, /Tab `Window b355c147` \(default name\):\n {2}- "\u03c0 - Clash TUN/);
	assert.match(text, /idle shell \(zsh, in Codes\)/);
	assert.match(text, /call `rex_rename` with `sessionLabel`/);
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
