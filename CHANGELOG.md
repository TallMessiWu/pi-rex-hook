# Changelog

## 0.2.2

- Lock `userRequested: true` renames by default (including when confirming an unchanged label) so natural-language rename requests are treated as user-locked, with an optional `lock` parameter on `rex_rename` to override explicitly.
- Refined the Session & Tab naming prompt: removed the rigid `4-10 characters` Chinese length range in favor of concise-first naming (allowing longer labels when needed for clarity), discouraged transient execution/batch/dispatch filler words in session names, and tightened the generalization example from `PR检视意见` to `PR检视`.

## 0.2.1

- Added automatic ownership tracking for newly created Rex sessions and tabs (`rex new`, `rex session new`, `rex window new`) in both `tool_result` (Pi `bash`/`codemode`) and `agent_end` (ACP / provider-native shell calls) so agent-spawned sessions/tabs with initial names are registered as `auto-managed` instead of `inspect-first`, without overwriting existing or user-locked entries.

## 0.2.0

- Added dedicated `rex_rename` tool (with hard code-level guard against overwriting user-locked labels) so renames are persisted immediately across all providers including `antigravity-acp` and parallel tabs.
- Added fallback rename tracking for `codemode` in `tool_result` and provider-native shell calls in `agent_end`.
- Added two-level Session + Tab (window) ownership tracking, auto-naming, and independent locking.
- Added multi-tab (session level) and multi-pane/split (tab level) generalization rules so narrow single-subtask labels broaden to a shared theme when sibling subtasks are added.
- Extended garbage collection on `session_start` to also prune closed tabs and tabs belonging to closed sessions.
- Added `/rex-tab-name` and optional `[session|tab|all]` scope argument to `/rex-lock` and `/rex-unlock`; enhanced `/rex-status` to display both session and tab status.

## 0.1.0

- Initial release.
- Bridges `rex __internal session-start --agent pi` into Pi via structured `systemPromptOptions.sections.rex`.
- Distinguishes agent-managed vs user-renamed Rex sessions with automatic lock on external manual rename.
- Supports user-language session labels (Chinese & English).
- Adds live-session garbage collection for closed Rex sessions on `session_start`.
- Adds `/rex-status`, `/rex-name`, `/rex-lock`, and `/rex-unlock` commands.
