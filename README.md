# Antigravity Guardian

[中文文档](./README.zh-CN.md)

**Antigravity Guardian** is a zero-dependency Node.js plugin for [Google Antigravity](https://antigravity.google) that brings a **Codex Guardian–style** independent small-model reviewer to Antigravity's **Auto** permission preset.

Instead of blocking every out-of-sandbox command or MCP call with manual prompts—or blindly turning on Turbo mode—Guardian evaluates risky actions against your recent user intent using a warm local small-model worker and returns structured 3-tier verdicts (`allow` / `ask` / `deny`).

---

## Features

- **Bound to Antigravity `Auto` mode**
  - `Auto` mode: Guardian active.
  - `Turbo` mode: Instant pass-through (zero overhead).
  - `Request Review` mode: Native manual prompts preserved.
  - Per-conversation manual override supported via `[guardian on]` / `[guardian off]` (or `【帮我审批】` / `【关闭帮我审批】`).
- **3-Layer Defense-in-Depth Architecture**
  1. **Layer 1 — Instant Fast-Allow (<1 ms)**: Safe built-ins, non-sensitive workspace file reads/edits, read-only MCP queries, and strictly single-command read-only shell checks (`git status`, `pwd`, `node -v`, etc.) pass immediately with zero LLM calls.
  2. **Layer 2 — Deterministic Cross-Platform Hard Redlines (<1 ms)**:
     - **Anti-tamper (`deny`)**: Blocks modifying or deleting the Guardian plugin directory, `~/.gemini/config/hooks.json`, `~/.gemini/guardian-config.json`, or `~/.gemini/guardian-state/`.
     - **Catastrophic commands (`deny`)**: Blocks `rm -rf /`, `mkfs.*`, `dd of=/dev/...`, fork bombs, `diskutil eraseDisk`, `diskpart`, `Remove-Item -Recurse` on system roots, `reg delete HKLM`, shutdown/reboot, etc.
     - **Secrets & credentials (`force_ask`, never sent to LLM)**: Plaintext keys (`sk-*`, `AIza*`, `ghp_*`, `AKIA*`, private keys, Bearer tokens) and sensitive paths (`.env`, `.ssh`, `.aws`, `.npmrc`, `.netrc`, `.kube/config`, `/etc/shadow`, `*.pem`, etc.) always escalate directly to you.
  3. **Layer 3 — Warm Local Small-Model Guardian**:
     - Runs a persistent localhost daemon (`127.0.0.1:0` with a random 32-byte auth token) backed by a single warm `agy --mode plan --input-format stream-json --output-format stream-json` worker (zero extra API key required).
     - Prompt-cache reuse cuts warm review latency by ~3–4× (~5–8 s vs ~20 s cold) and caches repeated pure read-only low-risk checks for 3 minutes in memory.
     - **Injection-isolated context (with subagent inheritance)**: Extracts only recent explicit user messages from `transcript.jsonl`—never raw web pages, tool outputs, or delegated system prompts. Subagents spawned by `/boost` or `invoke_subagent` securely inherit the root conversation's explicit user requests via `rootConversationId`.
     - **3-tier Codex verdicts**:
       - `allow` (`low` / `medium`) → `auto_approve`
       - `ask` (`high`) → `force_ask` (human confirmation)
       - `deny` (`critical` / prompt injection / exfiltration) → `deny` with rationale fed back to the main agent + immediate worker recycle & cache wipe.
     - **Fail-closed**: Timeouts, parse errors, or daemon failures always exit `0` with `force_ask` (never fail-open).
- **Zero Dependencies & Cross-Platform**: Works on Windows, macOS, and Linux with Node.js ≥ 18.18 and Antigravity CLI (`agy`).

---

## Requirements

- **Node.js** `>= 18.18.0` on `PATH`
- **Google Antigravity** (Desktop App or CLI) with `agy` CLI installed and signed in

---

## Installation

### Option 1: Install as a Global Antigravity Plugin (Recommended)

Clone this repository into your Antigravity plugins directory:

**macOS / Linux:**
```bash
git clone https://github.com/Eronest/antigravity-guardian.git \
  ~/.gemini/config/plugins/antigravity-guardian
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/Eronest/antigravity-guardian.git `
  "$env:USERPROFILE\.gemini\config\plugins\antigravity-guardian"
```

Then:
1. Open Antigravity **Customizations → Plugins** and ensure **Antigravity Guardian** is enabled (restart Antigravity if the new directory doesn't appear immediately).
2. Switch any conversation (or project) to the **Auto** permission preset to start using Guardian.

> **Upgrading from a standalone `hooks.json` setup?**
> Remove any legacy manual hook entry (such as `independent-review`) from `~/.gemini/config/hooks.json` so tool calls are not reviewed twice.

---

## Configuration

All runtime state (`daemon.json`, `audit.jsonl`, session toggles) is stored outside the plugin folder at `~/.gemini/guardian-state/` so upgrading the plugin never deletes your logs.

To customize settings without editing plugin source code, copy [`guardian-config.example.json`](./guardian-config.example.json) to `~/.gemini/guardian-config.json`:

```json
{
  "model": "gemini-helium-low",
  "language": "auto",
  "idleTtlMinutes": 15,
  "workerMaxReviews": 12,
  "workerMaxTokens": 64000,
  "readonlyCacheTtlSeconds": 180,
  "trustedCommands": [
    "^npm\\s+run\\s+(?:lint|typecheck)$"
  ],
  "extraReadonlyMcpTools": [
    "my_custom_search_tool"
  ],
  "extraSensitivePaths": [
    "company-secrets\\.json"
  ]
}
```

### Environment Variable Overrides

| Variable | Description | Default |
| :--- | :--- | :--- |
| `AGY_GUARDIAN_MODEL` | Reviewer model slug (e.g. `gemini-helium-low`, `gemini-4-hydrogen-low`) | `gemini-helium-low` |
| `AGY_GUARDIAN_LANG` | Verdict & prompt language (`auto`, `en`, `zh`) | `auto` |
| `AGY_BIN` | Explicit path to the `agy` CLI executable | Auto-detected |
| `AGY_GUARDIAN_CONFIG` | Path to custom JSON config file | `~/.gemini/guardian-config.json` |
| `AGY_GUARDIAN_STATE_DIR` | Directory for daemon state and redacted audit logs | `~/.gemini/guardian-state` |
| `GUARDIAN_LOG_PASS` | Set to `1` to also log fast-passed reads/edits in `audit.jsonl` | Unset (`0`) |

> **Note on model availability:** Default `gemini-helium-low` requires an Antigravity plan that includes that model. If your account uses a different fast model, set `model` in `~/.gemini/guardian-config.json` or `AGY_GUARDIAN_MODEL`.

---

## Audit Logging & Privacy

Every approval, escalation, and block is logged to `~/.gemini/guardian-state/audit.jsonl` (auto-rotated at 2 MB to `audit.prev.jsonl`). Built-in redaction masks private keys, `sk-*`, `AIza*`, `gh*_*`, `AKIA*`, Bearer tokens, and `password`/`token`/`secret`/`api_key` assignments before writing.

---

## Development & Testing

```bash
npm test
```

Runs the full zero-dependency unit, security-redline, i18n, custom-config, hook-subprocess, and privacy-sanitization test suite.

---

## License

[MIT](./LICENSE)
