import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
	buildNamingInstructions,
	extractRenameEvidenceFromMessages,
	isBuiltinPlaceholder,
	isBuiltinWindowPlaceholder,
	loadStore,
	parseSessionInspect,
	performProtectedRename,
	pruneStoreEntries,
	resolveOwnership,
	resolveTargetOwnership,
	sanitizeLabel,
	saveStore,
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
	assert.equal(isBuiltinPlaceholder("floral-ember"), false);
	assert.equal(isBuiltinPlaceholder("sglang-forge"), false);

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
});

test("resolveOwnership & resolveTargetOwnership track session and window independently", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-test-"));
	const storePath = path.join(dir, "rex-session-labels.json");
	const sessionId = "session:01a251a2-0000-7000-8000-000000000001";
	const windowId = "window:01a251a2-0000-7000-8000-000000000002";

	try {
		assert.equal(
			resolveOwnership({ sessionId, label: "floral-ember" }, storePath, "local"),
			"inspect-first",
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
	assert.match(autoPrompt, /2 tabs in session/);
	assert.match(autoPrompt, /Other named tabs in this Rex session: `PR44363检视`/);
	assert.match(autoPrompt, /2 panes\/splits in this tab/);
	assert.match(autoPrompt, /generalize/);
	assert.match(autoPrompt, /rex_rename/);

	const sessionLockedPrompt = buildNamingInstructions(
		multiTabInspect,
		"manual-locked",
		"auto-managed",
	);
	assert.match(sessionLockedPrompt, /Session is user-locked/);
	assert.doesNotMatch(sessionLockedPrompt, /Session naming \(`sessionLabel`\)/);
	assert.match(sessionLockedPrompt, /Tab naming \(`windowLabel`\)/);

	const bothLockedPrompt = buildNamingInstructions(
		multiTabInspect,
		"manual-locked",
		"manual-locked",
	);
	assert.match(bothLockedPrompt, /Do NOT automatically rename either/);
	assert.doesNotMatch(bothLockedPrompt, /generalize/);
});
