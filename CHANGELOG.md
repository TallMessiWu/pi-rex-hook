# Changelog

## 0.5.1

- **Expanded `/skill:` & prompt template naming**: moved background auto-naming trigger from `input` to `before_agent_start` (for `messageType === "user"` while still ignoring `source === "extension"` and `messageType === "custom"` runs), removing the `text.startsWith("/")` filter that previously blocked `/skill:...` and custom prompt template invocations.
- **Skill prompt normalization (`formatUserPromptForNaming`)**: parses Pi's expanded `<skill name="...">...</skill>` blocks, hoists trailing user arguments ahead of the skill body so explicit user context is never truncated by long `SKILL.md` files, strips the `References are relative to ...` boilerplate line, and retains the skill body's heading/language so Chinese skills invoked via English `/skill:...` slugs produce matching Chinese session/tab labels.

## 0.5.0

- **Background async auto-naming (zero TTFT / zero Prompt Cache bust)**: moved automatic Rex Session and multi-pane Tab naming out of the main model's turn into an asynchronous background model call triggered on `input` (similar to `pi-archimedes`'s `session-name`). The `<rex>` system prompt section is now 100% static from Turn 1 onward (`buildStaticNamingNotice`), eliminating both extra Turn 1 `rex_rename` tool round-trips and the Turn 1 → Turn 2 Prompt Cache invalidation.
- **Independent naming config with `archimedes.sessionName` inheritance**: reads optional `"pi-rex-hook"` (or `"rexHook"`) `{ autoRename, model, reasoning }` from Pi settings, automatically inheriting `model` and `reasoning` from `"archimedes.sessionName"` when not explicitly overridden, and falling back to the active model with clamped `minimal` reasoning.
- **Scalable tab-fair probing (up to 64+ tabs)**: replaced the flat 16-pane probe cap with tab-fair probing (`enrichInspectWithBlockInfo`) — up to 16 panes for the current multi-pane tab and 1 representative pane per other tab (preferring `focused_block_id`, with 1 idle-shell fallback for default-named multi-pane tabs), running with bounded concurrency (default 8). `probePane` now queries `title` and `process` in parallel so `cwd`/project context is preserved even when terminal titles are set.
- **4-level multi-tab naming priority + anti-drift**:
  1. Shared task theme across working tabs (`PR检视`);
  2. Shared or dominant project/repository (`>=75%` of working tabs, excluding home & generic container dirs like `Codes`) → project name (`sglang-forge`);
  3. 2 unrelated working tabs across projects → join both (`Clash与字体`);
  4. 3+ unrelated working tabs across projects → anchor the leftmost 2 working tabs in strict left-to-right order + `等` / `-etc` without count numbers (`Clash、字体等`, `clash-font-etc`), keeping the existing label unchanged when already accurate.
- **Large-session payload compression**: `summarizeSessionTabs` and `buildBackgroundNamingPayload` preserve exact left-to-right tab order and full project distribution across all tabs, compressing >30 working tabs to leftmost 15 + current + last 5 while keeping full project stats.
- Explicit natural-language rename requests still work via `rex_rename(..., userRequested: true)` (which aborts any in-flight background naming); `/rex-unlock` re-enables background naming on the next prompt; race-safe re-inspection in `performProtectedRename` prevents overwriting manual UI renames made while a background request is in flight.

## 0.4.3

- Recognized Rex server's built-in random session labels (`<adjective>-<noun>` from the exact 36-adjective × 48-noun word list, e.g. `drifting-meadow`, `floral-ember`, `quiet-meadow`, plus optional numeric collision suffix) via `isRexRandomSessionLabel` inside `isBuiltinPlaceholder`.
- Fresh Rex sessions now resolve directly to `auto-managed` instead of `inspect-first`, keep the turn-2 retry window open in `shouldMarkNamingDone` if turn 1 misses renaming, and avoid false manual-locking when a session label is cleared back to its default random name.

## 0.4.2

- Added explicit `auto-managed (unlocked)` action guidance in `buildNamingInstructions` for sessions (and multi-pane tabs) so agents actively compare the current auto-managed label against all working tabs/panes and call `rex_rename` on turn 1 whenever it is outdated or too narrow, even in single-pane tabs.

## 0.4.1

- Skip automatically renaming single-pane Rex tabs (`blockCount <= 1`) so Rex displays the pane's own terminal title in the tab bar; only synthesize a tab label when a tab has multiple panes (or when the user explicitly requests a tab rename).
- Added `needsRexAutoNaming` and `windowBlockCount` handling in `shouldMarkNamingDone` so a locked session with a 1-pane tab completes naming immediately without probing.

## 0.4.0

- Switched to one-time per-session Rex naming: naming policy and full `Session layout` (with per-pane probing) are injected only until the session/tab naming decision completes (skipping pure greetings on turn 1).
- Once naming is complete (or when both Rex session and tab are user-locked), subsequent turns skip `enrichInspectWithBlockInfo` completely and emit a compact static `buildCompletedNamingInstructions()` notice to maximize Prompt Cache hits; explicit natural-language rename requests via `rex_rename(..., userRequested: true)` remain supported.
- Added `isShortGreeting`, `shouldMarkNamingDone`, and `buildCompletedNamingInstructions` exports; `buildNamingInstructions` now accepts `{ conversationName }` and `normalizeTerminalTitle` strips leading `🔔` / `⚠️` prefixes.

## 0.3.0

- Naming prompt now includes a full Session → Tab → Pane layout: every pane (Rex block) in the session is listed with its terminal title, falling back to its foreground program and working directory (`idle shell (zsh, in Codes)`). The current pane is never probed and is shown as `this conversation (you)`; at most 16 panes are probed/rendered.
- Tab names are synthesized from all panes in the tab; session names are synthesized from all tabs (default-named tabs are judged by their pane titles). In a single-working-tab session the session label follows the tab topic and is renamed in the same `rex_rename` call.
- The prompt now always states the tab count and pane count (`1 tab`, `3 panes`) and no longer prints `Other named tabs in this Rex session`.
- New exports: `normalizeTerminalTitle`, `probePane`, `enrichInspectWithBlockInfo`, `describePane`; `parseSessionInspect` now returns per-window `blocks`.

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
