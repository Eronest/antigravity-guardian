# Antigravity Guardian

[English README](./README.md)

**Antigravity Guardian** 是一个零外部依赖的 [Google Antigravity](https://antigravity.google) 标准插件，为 Antigravity 的 **Auto** 权限模式引入类似 **OpenAI Codex Guardian** 的本地小模型独立安全审核机制。

开启后，你既不必在 `Auto` 模式下被常规命令与只读 MCP 的弹窗频繁打断，也无需为了省事直接切到高风险的 `Turbo` 模式：常规安全操作毫秒级放行，高危红线确定性拦截，边界命令与写操作 MCP 交由本地常驻小模型结合用户意图给出三档裁决（`allow` / `ask` / `deny`）。

---

## 核心特性

- **与 Antigravity 权限预设无感联动**
  - **`Auto` 模式**：Guardian 自动生效。
  - **`Turbo` 模式**：极速跳过，零额外延迟。
  - **`Request Review` 模式**：保留原生人工审批。
  - 支持单会话手动口令开关：`【帮我审批】` / `【关闭帮我审批】`（或 `[guardian on]` / `[guardian off]`）。
- **三层纵深防御架构**
  1. **第 1 层 — 确定性瞬时放行（<1 ms）**：安全内置工具、工作区内普通文件读写与批量编辑、只读 MCP 工具，以及无管道/无变量展开的单条只读命令（如 `git status`、`pwd`、`node -v`）直接放行，零模型开销。
  2. **第 2 层 — 跨平台硬红线拦截（<1 ms）**：
     - **防篡改（直接 `deny`）**：禁止修改或删除 Guardian 插件目录、`~/.gemini/config/hooks.json`、`~/.gemini/guardian-config.json` 与 `~/.gemini/guardian-state/`。
     - **高破坏命令（直接 `deny`）**：覆盖 Windows / macOS / Linux 常见灾难操作（`rm -rf /`、`mkfs.*`、`dd of=/dev/...`、Fork 炸弹、`diskutil eraseDisk`、`diskpart`、递归删系统目录、`reg delete HKLM`、关机重启等）。
     - **明文密钥与凭证路径（直接转人工 `force_ask`，绝不发给模型）**：命中私钥、`sk-*`、`AIza*`、`gh*_*`、`AKIA*`、Bearer Token 或 `.env` / `.ssh` / `.aws` / `.npmrc` / `.netrc` / `.kube/config` / `/etc/shadow` / `*.pem` 等敏感路径时，直接交由你本人确认。
  3. **第 3 层 — 常驻本地小模型 Guardian**：
     - 后台运行仅监听 `127.0.0.1` 随机端口 + 32 字节随机令牌的守护进程，内部常驻单个 `agy --mode plan --input-format stream-json --output-format stream-json` 工作进程（复用本机登录态，无需额外 API Key）。
     - 借助 Prompt Cache 复用，热审延迟相比冷启动提速约 3–4 倍，且对纯只读低风险命令内置 3 分钟内存缓存。
     - **防间接提示注入隔离（支持子代理回溯）**：仅从 `transcript.jsonl` 提取最近的用户显式请求，绝不把网页、命令输出或子代理系统提示词拼入审核上下文；`/boost` 与 `invoke_subagent` 派生的子代理会自动安全回溯根会话的用户显式意图。
     - **Codex 三档裁决**：
       - `allow`（`low` / `medium`）→ 自动放行（`auto_approve`）
       - `ask`（`high`）→ 强制弹窗请人工确认（`force_ask`）
       - `deny`（`critical` / 越权 / 注入 / 外传）→ 自动阻断并把原因反馈给主 Agent，同时立即销毁重建工作进程并清空缓存。
     - **故障闭环安全（Fail-closed）**：守护进程超时、解析失败或异常一律返回 `force_ask` 并以退出码 `0` 结束，绝不静默放行。
- **零依赖 & 跨平台**：支持 Windows、macOS、Linux（需 Node.js ≥ 18.18 与已登录的 `agy` CLI）。

---

## 安装方式

将仓库克隆到 Antigravity 全局插件目录即可：

**Windows (PowerShell):**
```powershell
git clone https://github.com/Eronest/antigravity-guardian.git `
  "$env:USERPROFILE\.gemini\config\plugins\antigravity-guardian"
```

**macOS / Linux:**
```bash
git clone https://github.com/Eronest/antigravity-guardian.git \
  ~/.gemini/config/plugins/antigravity-guardian
```

安装完成后：
1. 在 Antigravity 的 **Customizations → Plugins** 中确认 **Antigravity Guardian** 已启用（若新目录未立即刷新，重启一次 Antigravity 即可）。
2. 将任意会话或项目切换到 **Auto** 模式即可体验。

> **从旧版全局 `hooks.json` 脚本迁移？**
> 请务必删除 `~/.gemini/config/hooks.json` 中手动配置的旧钩子（例如 `independent-review`），避免同一工具调用被重复审核两次。

---

## 自定义配置

运行期状态文件（`daemon.json`、脱敏日志 `audit.jsonl`、单会话开关）均独立存放在 `~/.gemini/guardian-state/`，更新插件不会覆盖你的日志或配置。

如需自定义模型、语言或额外白名单，无需修改插件源码，直接参考 [`guardian-config.example.json`](./guardian-config.example.json) 创建 `~/.gemini/guardian-config.json`（该文件同样受第 2 层防篡改红线保护）：

```json
{
  "model": "gemini-helium-low",
  "language": "zh",
  "idleTtlMinutes": 15,
  "workerMaxReviews": 12,
  "workerMaxTokens": 64000,
  "readonlyCacheTtlSeconds": 180,
  "trustedCommands": [
    "^npm\\s+run\\s+(?:lint|typecheck)$"
  ],
  "extraReadonlyMcpTools": [],
  "extraSensitivePaths": []
}
```

### 常用环境变量（优先级高于配置文件）

| 变量名 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `AGY_GUARDIAN_MODEL` | 审核小模型名称（如 `gemini-helium-low`、`gemini-4-hydrogen-low`） | `gemini-helium-low` |
| `AGY_GUARDIAN_LANG` | 裁决理由与提示语言（`auto`、`zh`、`en`） | `auto` |
| `AGY_BIN` | 手动指定 `agy` 可执行文件路径 | 自动探测 |
| `AGY_GUARDIAN_CONFIG` | 自定义 JSON 配置文件路径 | `~/.gemini/guardian-config.json` |
| `AGY_GUARDIAN_STATE_DIR` | 守护进程状态与审计日志目录 | `~/.gemini/guardian-state` |
| `GUARDIAN_LOG_PASS` | 设为 `1` 时连同瞬时放行记录一并写入 `audit.jsonl` | 未开启 |

> **关于模型权限**：默认模型为 `gemini-helium-low`。如果你的账号套餐不可用该模型，可在 `~/.gemini/guardian-config.json` 或环境变量 `AGY_GUARDIAN_MODEL` 中切换为账号可用的快速小模型。

---

## 审计日志与隐私保护

所有审核决策均脱敏记录至 `~/.gemini/guardian-state/audit.jsonl`（超过 2 MB 自动轮转至 `audit.prev.jsonl`），写入前自动遮罩私钥、`sk-*`、`AIza*`、`gh*_*`、`AKIA*`、Bearer Token 及常见口令字段。

---

## 运行测试

```bash
npm test
```

内置零依赖自动化测试，涵盖权限路由、跨平台红线、自定义配置加载、脱敏校验、钩子子进程故障闭环以及仓库隐私扫描。

---

## 开源协议

[MIT](./LICENSE)
