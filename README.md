# pi-rex-hook

一个用于 [Pi](https://pi.dev) 的轻量扩展，补齐 [Rex](https://rex.sh) 终端对 Pi 缺失的 `SessionStart` Hook，并提供**智能、两层对称（Session + Tab）、绝不误覆盖手动名称**的 Rex 自动命名能力。

## 特性

- **原生接通 Rex 上下文**：检测到 `REX_BLOCK` 时自动调用 `rex __internal session-start --agent pi`，通过 Pi 1.8+ 的结构化 `systemPromptOptions.sections.rex` 注入（状态未变化时不破坏 Prompt Cache）；在 Ghostty / 系统终端等非 Rex 环境中完全静默、零开销。
- **后台异步小模型自动命名 + 全程静态提示词（零首轮往返、零 Prompt Cache 失效）**：
  - 自动命名不再占用主模型对话轮次，也不再往首轮系统提示词塞入动态布局；`<rex>` 系统提示词段从第 1 轮起全程完全静态，保证 Prompt Cache 从头命中。
  - 首条实质消息在 `before_agent_start` 阶段于后台异步探测布局并调用轻量模型（兼容 `/skill:...` 与自定义 prompt 模板展开，并将用户附加参数置顶、保留技能正文语境；默认自动继承 `settings.json` 中 `archimedes.sessionName` 的 `model`/`reasoning` 配置，也可在 `"pi-rex-hook"` 下单独配置 `{ autoRename, model, reasoning }`，缺省回退当前模型 + `minimal` reasoning），静默完成 Rex 侧边栏与多 Pane Tab 重命名。
  - 写入前再次实时检测 Rex 状态，即使在后台请求飞行期间你手动改了名也会自动上锁、绝不覆盖；执行 `rex_rename` / `/rex-name` / `/rex-tab-name` / `/rex-lock` 时立即中止在途后台任务。
- **可扩展的 4 级多 Tab 命名与按 Tab 公平探测（支持 1～50+ Tab）**：
  - **按 Tab 公平探测**：当前多 Pane Tab 独立探测最多 16 个分屏；其他每个 Tab 仅探测 1 个代表 Pane（优先 `focused_block_id`，并发限流），避免前面的多分屏 Tab 挤占预算导致后面的 Tab 失明，并同时保留终端标题与 `cwd` 项目信息。
  - **严格保留从左到右 Tab 顺序 + 4 级命名优先级**：
    1. **共同任务主题**：多 Tab 做同类子任务 → 提炼共同主题（如 `PR44363检视` + `PR44364检视` → `PR检视`）；
    2. **共同 / 主导项目（≥75%）**：不同任务但 ≥75% 工作 Tab 位于同一项目/仓库（自动排除 `~` 及 `Codes` 等通用容器目录）→ 直接使用项目名（如 `sglang-forge`）；
    3. **2 个跨项目无关 Tab**：拼接两个简短主题（如 `Clash与字体`）；
    4. **3 个及以上跨项目无关 Tab（6、15、30+ Tab）**：按从左到右顺序锚定最左前 2 个工作 Tab + `等` / `-etc`（不带数字，如 `Clash、字体等`、`clash-font-etc`），配合防抖机制避免后续继续开新 Tab 时来回改名漂移。
  - **单 Pane Tab 穿透**：单 Pane Tab 不自动改 Tab 名，直接让 Rex 显示该 Pane 自身的终端标题（如 `session-name` 插件写入的标题）。
- **专用 `rex_rename` 工具 + 代码级防覆盖**：
  - 当你通过自然语言明确要求改名时，模型调用 `rex_rename(..., userRequested: true)` 即时改名并**默认自动上锁**（可用 `lock: false` 或 `/rex-unlock` 恢复自动管理）。
  - 工具层带有**硬拦截**：对已锁定的 Session 或 Tab，除非显式传入 `userRequested: true`，代码直接拒绝覆盖；同时保留 `tool_result`（兼容 `bash` / `codemode`）和 `agent_end` 兜底对账。
- **Session + Tab 两层独立锁定**：Session（侧边栏）与 Tab / Window（标签页）分别记录状态。任意一层只要被你在 Rex UI、CLI、自然语言要求改名或 `/rex-name`、`/rex-tab-name`、`/rex-lock` 手动改过名，就会独立上锁，**绝不自动覆盖**，另一层仍可正常自动管理。未记录过的非空名称在 `inspect-first` 下若已是明确项目名或中文自定义名，同样保留不动。
- **跟随对话语言**：简洁优先——中文对话起简短清晰的中文/中英混排标签（避免“批量/并行/多个/调度/处理/意见”等填充词）；英文对话使用小写短横线标签（如 `pr-review`、`fix-login-redirect`）。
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
