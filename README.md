# pi-rex-hook

一个用于 [Pi](https://pi.dev) 的轻量扩展，补齐 [Rex](https://rex.sh) 终端对 Pi 缺失的 `SessionStart` Hook，并提供**智能、不误覆盖手动名称**的 Rex Session 自动命名能力。

## 特性

- **原生接通 Rex 上下文**：检测到 `REX_BLOCK` 时自动调用 `rex __internal session-start --agent pi`，通过 Pi 1.8+ 的结构化 `systemPromptOptions.sections.rex` 注入（状态未变化时不破坏 Prompt Cache）；在 Ghostty / 系统终端等非 Rex 环境中完全静默、零开销。
- **区分 Agent 命名 vs 手动命名**：
  - 本地状态文件（`~/.pi/agent/rex-session-labels.json`，遵循 `PI_CODING_AGENT_DIR`）按 `session_id` 追踪 agent 写入的名称：
  - **自动管理（`auto-managed`）**：由 agent 命名的 session，在工作区明显切换任务时会自动更新名称。
  - **手动锁定（`manual-locked`）**：一旦你在 Rex UI、CLI 或通过 `/rex-name`、`/rex-lock` 修改了名字，扩展会自动察觉并上锁，**绝不再自动覆盖**。
  - **首次观察（`inspect-first`）**：未记录过的非空名称会交给模型判断——若是 Rex 自动生成的无意义随机词（如 `floral-ember`、`Onboarding`）则自动命名；若已是明确的项目名或中文自定义名则保留不动。
- **跟随对话语言**：中文对话起简短中文标签（如 `排查PDF乱码`、`配置Rex插件`），英文对话使用小写短横线标签（如 `fix-login-redirect`）。
- **自动回收已关闭 Session**：每次 `session_start` 后台对照 `rex session ls --json` 清理当前 Rex server 已关闭的 session 记录（不影响其他远程 server 的记录），并附带 90 天过期兜底，状态文件不会无限膨胀。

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
| `/rex-status` | 查看当前 Rex session 名称与管理状态（自动管理 / 首次观察 / 已锁定） |
| `/rex-name <名称>` | 重命名当前 Rex session 并立即锁定，防止后续自动覆盖 |
| `/rex-lock` | 手动锁定当前 Rex session 名称 |
| `/rex-unlock` | 解锁当前 Rex session，恢复随任务自动更新 |

## 与 Pi 会话命名插件（如 `session-name`）的关系

两者管理不同层级，互不冲突、互补使用：
- **Pi `session-name` 插件**：管理 Pi 内部对话名（用于 `/resume` 和终端标题栏）。
- **`pi-rex-hook`**：管理外层 Rex 工作区侧边栏的 Session 名称，并让 Pi 原生感知 Rex 终端环境（支持开 Tab、分屏、读取其他 Pane 输出等）。

## 开发与测试

```sh
npm test
```

## License

MIT
