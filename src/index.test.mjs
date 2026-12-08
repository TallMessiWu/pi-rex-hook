import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
	buildNamingInstructions,
	isBuiltinPlaceholder,
	loadStore,
	pruneStoreEntries,
	resolveOwnership,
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

test("isBuiltinPlaceholder identifies placeholder labels", () => {
	assert.equal(isBuiltinPlaceholder(""), true);
	assert.equal(isBuiltinPlaceholder("Onboarding"), true);
	assert.equal(isBuiltinPlaceholder("Session 1"), true);
	assert.equal(isBuiltinPlaceholder("Untitled"), true);
	assert.equal(isBuiltinPlaceholder("floral-ember"), false);
	assert.equal(isBuiltinPlaceholder("sglang-forge"), false);
});

test("resolveOwnership transitions auto-managed -> manual-locked on external rename", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "pi-rex-hook-test-"));
	const storePath = path.join(dir, "rex-session-labels.json");
	const sessionId = "session:01a251a2-0000-7000-8000-000000000001";

	try {
		// Unseen random/custom label -> inspect-first
		assert.equal(
			resolveOwnership({ sessionId, label: "floral-ember" }, storePath, "local"),
			"inspect-first",
		);

		// Unseen builtin placeholder -> auto-managed
		assert.equal(
			resolveOwnership({ sessionId, label: "Onboarding" }, storePath, "local"),
			"auto-managed",
		);

		// Agent renamed it -> auto-managed while label matches
		saveStore(
			{
				[sessionId]: {
					autoLabel: "配置Rex插件",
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

		// User renamed externally in Rex UI -> auto-locks as manual-locked
		assert.equal(
			resolveOwnership({ sessionId, label: "sglang-forge" }, storePath, "local"),
			"manual-locked",
		);
		const saved = loadStore(storePath);
		assert.equal(saved[sessionId]?.locked, true);

		// Remains locked even if label changes again
		assert.equal(
			resolveOwnership({ sessionId, label: "another-name" }, storePath, "local"),
			"manual-locked",
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("pruneStoreEntries cleans closed sessions on current server but keeps remote servers", () => {
	const now = Date.now();
	const liveId = "session:live";
	const closedLocalId = "session:closed-local";
	const remoteId = "session:remote-host";
	const expiredRemoteId = "session:expired-remote";

	const store = {
		[liveId]: { autoLabel: "当前任务", server: "local", updatedAt: now },
		[closedLocalId]: { autoLabel: "已关闭", server: "local", updatedAt: now },
		[remoteId]: { autoLabel: "远程机器", server: "ssh://devbox", updatedAt: now },
		[expiredRemoteId]: {
			autoLabel: "过期远程",
			server: "ssh://oldbox",
			updatedAt: now - 100 * 24 * 60 * 60 * 1000,
		},
	};

	// Safety guard: if current session isn't in liveIds, don't prune anything
	const skipped = pruneStoreEntries(store, new Set(["session:other"]), liveId, "local", now);
	assert.equal(skipped.removed, 0);
	assert.equal(Object.keys(skipped.next).length, 4);

	// Normal GC: prunes closed local & expired remote, keeps live local & active remote
	const { next, removed } = pruneStoreEntries(store, new Set([liveId]), liveId, "local", now);
	assert.equal(removed, 2);
	assert.deepEqual(Object.keys(next).sort(), [liveId, remoteId].sort());
});

test("buildNamingInstructions reflects each ownership mode", () => {
	const info = { sessionId: "session:1", label: "sglang-forge" };
	assert.match(buildNamingInstructions(info, "manual-locked"), /Do NOT automatically rename/);
	assert.match(buildNamingInstructions(info, "auto-managed"), /auto-managed by agent/);
	assert.match(buildNamingInstructions(info, "inspect-first"), /untracked/);
});
