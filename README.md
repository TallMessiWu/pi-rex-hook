# pi-rex-hook

一个用于 [Pi](https://pi.dev) 的轻量扩展，补齐 [Rex](https://rex.sh) 终端对 Pi 缺失的 `SessionStart` Hook，并提供**智能、两层对称（Session + Tab）、绝不误覆盖手动名称**的 Rex 自动命名能力。

## 特性

- **原生接通 Rex 上下文**：检测到 `REX_BLOCK` 时自动调用 `rex __internal session-start --agent pi`，通过 Pi 1.8+ 的结构化 `systemPromptOptions.sections.rex` 注入（状态未变化时不破坏 Prompt Cache）；在 Ghostty / 系统终端等非 Rex 环境中完全静默、零开销。
- **专用 `rex_rename` 工具 + 代码级防覆盖**：
  - 扩展内置轻量 `rex_rename` 工具（支持单次调用同时设置 `sessionLabel` 和 `windowLabel`），改名同时**即时落盘记账**，彻底兼容 `antigravity-acp` 等原生工具 provider 以及多 Tab 并发场景。
  - 同时保留 `tool_result`（兼容 `bash` / `codemode`）和 `agent_end` 兜底对账。
  - 工具层带有**硬拦截**：对已锁定的 Session 或 Tab，除非显式传入 `userRequested: true`，代码直接拒绝覆盖；当你通过自然语言明确要求改名时，模型传入 `userRequested: true` 完成改名并**默认自动上锁**（可用 `lock: false` 或 `/rex-unlock` 恢复自动管理）。
- **Session + Tab 两层对称自动命名与向上泛化**：
  - **独立追踪与锁定**：Session（侧边栏）与 Tab / Window（标签页）分别记录状态。任意一层只要被你在 Rex UI、CLI、自然语言要求改名或 `/rex-name`、`/rex-tab-name`、`/rex-lock` 手动改过名，就会独立上锁，**绝不自动覆盖**，另一层仍可正常自动管理。
  - **多 Tab 向上泛化**：当同一自动管理的 Session 下多个 Tab 处理同类子任务时（例如 Tab 1 看 `PR 44363`、Tab 2 看 `PR 44364`），两个 Tab 分别保持各自具体名（如 `PR44363检视`、`PR44364检视`），外层 Session 自动向上泛化为共同主题（如 `PR检视`）。
  - **多 Split 向上泛化**：同一自动管理的 Tab 内若有多个分屏（block）并行处理同类子任务，Tab 名同样会向上泛化。
  - **首次观察（`inspect-first`）**：未记录过的非空名称交给模型判断——若是 Rex 自动生成的无意义随机词（如 `floral-ember`、`Onboarding`）则自动命名；若已是明确的项目名或中文自定义名则保留不动。内置默认占位名（如 `Window 264dc4ae`）直接进入自动管理。
- **Session → Tab → Pane 全局布局感知 + 一次命名零开销**：仅在当前会话尚未完成一次命名决策前探测并注入当前 Session 下每个 Tab 及其所有 Pane（Rex block）的终端标题或前台进程（当前 Pane 标注为 `this conversation (you)`）。仅在多 Pane 分屏时综合命名 Tab，单 Pane Tab 不自动改 Tab 名（直接让 Rex 显示该 Pane 自身的终端标题）；Session 名综合其下所有 Tab（默认名的 Tab 则看其 Pane 标题）命名。命名完成（或无需自动命名）后后续轮次不再探测其他 Pane，仅保留静态短提示，保证 Prompt Cache 命中（用户口头明确要求改名时仍可通过 `rex_rename` 执行）。
- **跟随对话语言**：简洁优先、按需可长——中文对话起简短清晰的中文/中英混排标签（如 `PR检视`、`排查PDF乱码`、`PR44363检视`），避免塞入“批量/并行/调度”等冗余修饰词；英文对话使用小写短横线标签（如 `pr-review`、`fix-login-redirect`）。
- **自动回收已关闭 Session 与 Tab**：每次 `session_start` 后台对照 `rex session ls --json` 与当前 session 的 window 列表，清理当前 Rex server 已关闭的 session 和 tab 记录（不影响其他远程 server 记录），并附带 90 天过期兜底。

## 安装（多机一键同步）

```sh
pi install git:github.com/TallMessiWu/pi-rex-hook
```

更新与卸载：

```sh
pi update git:github.com/TallMessiWu/pi-rex-hook
pi remove git:github.com/TallMessiWu/pi-rex-hook
```

安装完成后在 Pi 里执行 `/reload` 或重启 Pi 即可生效。

## 可用命令

| 命令 | 说明 |
| --- | --- |
| `/rex-status` | 查看当前 Rex Session 与 Tab 名称、管理状态及 Tab 数量 |
| `/rex-name <名称>` | 重命名当前 Rex Session 并立即锁定 |
| `/rex-tab-name <名称>` | 重命名当前 Rex Tab（window）并立即锁定 |
| `/rex-lock [session\|tab\|all]` | 手动锁定名称（默认 `session`，也可只锁 `tab` 或 `all` 全锁） |
| `/rex-unlock [session\|tab\|all]` | 解锁名称，恢复随任务自动更新（默认 `session`） |

## 与 Pi 会话命名插件（如 `session-name`）的关系

两者管理不同层级，互不冲突、互补使用：
- **Pi `session-name` 插件**：管理 Pi 内部对话名（用于 `/resume` 和终端标题栏）。
- **`pi-rex-hook`**：管理外层 Rex 工作区侧边栏的 Session 名称与顶部 Tab 名称，并让 Pi 原生感知 Rex 终端环境（支持开 Tab、分屏、读取其他 Pane 输出等）。

## 开发与测试

```sh
npm test
```

## License

MIT
