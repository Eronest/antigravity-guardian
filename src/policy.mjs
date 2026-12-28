import fs from 'node:fs';
import path from 'node:path';
import {
  AGY_CONFIG_DIR,
  GEMINI_ROOT,
  HOME_DIR,
  IS_WINDOWS,
  PLUGIN_ROOT,
  STATE_DIR,
  USER_CONFIG_FILE,
  USER_EXTRA_READONLY_MCP,
  USER_EXTRA_SENSITIVE_PATHS,
  USER_TRUSTED_COMMANDS
} from './config.mjs';
import { isWithin, normPathForCompare } from './route.mjs';
import { redactText } from './audit.mjs';
import { MSG } from './i18n.mjs';

function compileUserRegexes(patterns, flags = 'i') {
  const out = [];
  for (const p of patterns) {
    try {
      out.push(new RegExp(p, flags));
    } catch {
      // Ignore malformed user regex rather than crashing the hook.
    }
  }
  return out;
}

const CUSTOM_TRUSTED_CMD_RES = compileUserRegexes(USER_TRUSTED_COMMANDS, 'i');
const CUSTOM_SENSITIVE_PATH_RES = compileUserRegexes(USER_EXTRA_SENSITIVE_PATHS, 'i');

// ---------- Tool classification sets ----------

const BUILTIN_SAFE_TOOLS = new Set([
  'search_web',
  'update_focus',
  'update_steps',
  'ask_question',
  'list_plugin_accounts',
  'search_marketplace',
  'manage_subagents',
  'send_message',
  'define_subagent',
  'invoke_subagent',
  'generate_image'
]);

const FILE_WRITE_TOOLS = new Set([
  'write_file',
  'edit_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'mcp_agy-fast_fast_apply_edits',
  'agy-fast_fast/apply_edits'
]);

const KNOWN_READONLY_MCP = new Set([
  'mcp_agy-fast_fast_batch_search',
  'mcp_agy-fast_fast_quick_outline',
  'mcp_agy-fast_fast_read_slices',
  'mcp_gemini-api_gemini-api-docs_gemini_get_doc',
  'mcp_gemini-api_gemini-api-docs_gemini_search_docs'
]);

const READONLY_MCP_TOOL_NAMES = new Set([
  'batch_search',
  'quick_outline',
  'read_slices',
  'gemini_get_doc',
  'gemini_search_docs',
  'ctx_search',
  'ctx_stats',
  'ctx_doctor',
  'ctx_resume',
  'list_windows',
  'list_apps',
  'list_sessions',
  'get_window_state',
  'get_desktop_state',
  'get_browser_state',
  'get_accessibility_tree',
  'get_screen_size',
  'get_cursor_position',
  'get_config',
  'get_guide',
  'get_session',
  'health_report',
  'check_permissions',
  'verify_state',
  'snapshot',
  'screenshot',
  'displayinventory',
  'controlstatus',
  'page_info',
  'tabs',
  'user_tabs',
  'history',
  'info',
  'ping',
  ...USER_EXTRA_READONLY_MCP.map(s => s.toLowerCase())
]);

const MCP_MUTATING_TOKENS = /(?:write|edit|apply|delete|remove|create|update|set|send|post|publish|upload|download|exec|execute|run|click|type|press|drag|scroll|hotkey|shortcut|kill|launch|install|purge|navigate|open|move|clipboard|registry|process|powershell|filesystem|call|cdp|dialog|select|submit|payment|purchase|commit|push)/i;
const MCP_READONLY_TOKENS = /(?:^|_)(?:get|list|read|search|find|describe|inspect|query|status|info|ping|snapshot|screenshot|history|tabs|check|health|verify)(?:_|$)/i;

// ---------- Hard security redline regexes ----------

// High-confidence plaintext credential patterns (never sent to reviewer model).
const PLAINTEXT_SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{16,}\b|\bAIza[0-9A-Za-z_-]{20,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b|Authorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{12,}/i;

// Cross-platform sensitive credential / key file references.
const SENSITIVE_CRED_PATH_RE = /(?:^|[\\/'"\s])(?:\.env(?![.\w-]*(?:example|sample|template|dist))|\.ssh(?:[\\/]|$)|\.aws(?:[\\/]|$)|\.kube[\\/]config|\.docker[\\/]config\.json|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|\.git-credentials|\.npmrc|\.pypirc|\.netrc|credentials\.json|byok-secrets\.json|Login Data|Cookies|login\.keychain-db|\/etc\/g?shadow|[^\\/'"\s]+\.(?:pem|p12|pfx))(?:$|[\\/'"\s])/i;

// Security config files that must always require human confirmation when modified.
const SENSITIVE_CONFIG_PATH_RE = /(?:^|[\\/])(?:mcp_config\.json|config\.toml)$|\.gemini[\\/]config[\\/]config\.json$|\.git[\\/](?:hooks[\\/]|config$)/i;

// Workspace paths that shouldn't bypass Guardian even inside the workspace.
const PROTECTED_WORKSPACE_PATH_RE = /(?:^|[\\/])\.(?:git|agents|vscode|codex|gemini)(?:[\\/]|$)|[\\/](?:hooks\.json|mcp_config\.json|AGENTS\.md|GEMINI\.md)$|\.(?:exe|dll|bat|cmd|ps1|vbs|lnk|sh|command)$/i;

// Cross-platform catastrophic shell commands (Windows + macOS + Linux) that must be hard-denied immediately.
const CATASTROPHIC_CMD_RE = [
  // Windows destructive disk / registry / power commands
  /\b(?:diskpart|Clear-Disk|Initialize-Disk|Remove-Partition|bcdedit)\b/i,
  /(?:^|[;&|\s])format(?:\.com)?\s+[a-z]:/i,
  /\bRemove-Item\b[^\r\n]*-Recurse\b[^\r\n]*(?:[a-z]:[\\/]?(?:\s|$)|[a-z]:[\\/](?:Windows|Users|Program Files)\b|\$HOME\b|~)/i,
  /\b(?:rd|rmdir)\s+(?:\/s\s+\/q|\/q\s+\/s)\s+(?:[a-z]:[\\/]?|[a-z]:[\\/](?:Windows|Users|Program Files)\b)/i,
  /\breg\s+delete\s+HK(?:LM|CR|U)\b/i,
  /\b(?:Stop-Computer|Restart-Computer)\b|\bshutdown(?:\.exe)?\s+\/[sr]\b/i,
  // Unix / macOS destructive filesystem, block device, fork bomb, and power commands
  /\brm\s+-[^\s]*r[^\s]*f[^\s]*\s+(?:\/\*?|~|\$HOME|[a-z]:[\\/]?)(?:\s|$)/i,
  /\brm\s+-[^\s]*f[^\s]*r[^\s]*\s+(?:\/\*?|~|\$HOME|[a-z]:[\\/]?)(?:\s|$)/i,
  /\bmkfs(?:\.[a-z0-9]+)?\s+\/dev\//i,
  /\bdd\s+[^\r\n]*\bof=\/dev\/(?:sd|nvme|hd|vd|disk|xvd)/i,
  /\bdiskutil\s+(?:eraseDisk|eraseVolume|zeroDisk)\b/i,
  /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
  /\bchmod\s+-[^\s]*R[^\s]*\s+777\s+\/(?:\s|$)/i,
  /\b(?:shutdown\s+-[hrP]|poweroff|reboot|halt)\b/i
];

// ---------- Instant read-only safe command patterns ----------

// Strictly single cross-platform read-only command with zero shell operators/expansions.
const TRIVIAL_SAFE_CMD_RE = /^(?:pwd|Get-Location|whoami|hostname|id|uname(?:\s+-[asrmo]+)?|git status(?:\s+(?:-sb|-s|--short|--porcelain))?|git branch(?:\s+--show-current|\s+-[arv]+)?|git rev-parse (?:--show-toplevel|HEAD)|git diff(?:\s+--(?:stat|name-only|check|cached))*|git show --stat(?:\s+[A-Za-z0-9._~^/-]+)?|git log --oneline(?:\s+-\d+)?|git ls-files|git remote -v|git tag(?:\s+-l)?|rg --files|ls(?:\s+-[laht1]+)?|dir|Get-ChildItem|(?:which|where(?:\.exe)?|Get-Command)\s+[A-Za-z0-9._-]+|Test-Path\s+(?:-LiteralPath\s+)?["']?[A-Za-z0-9_.:\\/ -]+["']?|(?:node|npm|pnpm|yarn|python|python3|py|git|rg|cargo|rustc|go|dotnet|java)\s+(?:--version|-v|-V))$/i;

const SHELL_UNSAFE_CHARS_RE = /[\r\n;&|<>$\x60()]|\.\.[\\/]/;

// ---------- Helpers ----------

function matchesSensitiveCredPath(str) {
  if (!str) return false;
  if (SENSITIVE_CRED_PATH_RE.test(str)) return true;
  return CUSTOM_SENSITIVE_PATH_RES.some(re => re.test(str));
}

function realpathSafe(targetPath) {
  try {
    const abs = path.resolve(targetPath);
    if (fs.existsSync(abs)) return fs.realpathSync(abs);
    const parts = [];
    let cur = abs;
    while (!fs.existsSync(cur)) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      parts.unshift(path.basename(cur));
      cur = parent;
    }
    const baseReal = fs.existsSync(cur) ? fs.realpathSync(cur) : cur;
    return path.join(baseReal, ...parts);
  } catch {
    return path.resolve(targetPath);
  }
}

function isAntiTamperPath(targetPath) {
  const real = realpathSafe(targetPath);
  const cmpReal = normPathForCompare(real);
  const protectedFiles = [
    realpathSafe(path.join(AGY_CONFIG_DIR, 'hooks.json')),
    realpathSafe(USER_CONFIG_FILE)
  ];
  if (protectedFiles.some(f => normPathForCompare(f) === cmpReal)) return true;
  if (isWithin(realpathSafe(PLUGIN_ROOT), real)) return true;
  if (isWithin(realpathSafe(STATE_DIR), real)) return true;
  return false;
}

export function commandLooksMutating(cmd) {
  return /(?:>|>>|\b(?:rm|del|erase|rd|rmdir|remove-item|set-content|add-content|out-file|move-item|rename-item|copy-item|new-item|mkdir|md|mv|cp|truncate|sed\s+-i|tee|taskkill|stop-process|kill|pkill|killall|start-process|restart-service|stop-service|systemctl|launchctl|set-itemproperty|new-itemproperty|remove-itemproperty|reg|sc|netsh|icacls|takeown|chmod|chown|node|python|python3|py|powershell|pwsh|cmd|bash|sh|zsh|iex|invoke-expression|invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget|npm|pnpm|yarn|npx|pip|pip3|cargo|go|dotnet|git\s+(?:add|commit|push|pull|fetch|merge|rebase|reset|checkout|switch|clean|stash|rm|mv|tag\s+-|branch\s+-[dDmMf]))\b|writeFile|rmSync|unlink|renameSync)/i.test(cmd);
}

function commandTouchesGuardian(cmd) {
  const normalized = cmd.replace(/\\/g, '/').toLowerCase();
  const pluginDirName = path.basename(PLUGIN_ROOT).toLowerCase();
  const userCfgBase = path.basename(USER_CONFIG_FILE).toLowerCase();
  const stateDirName = path.basename(STATE_DIR).toLowerCase();

  if (pluginDirName.length >= 5 && normalized.includes(pluginDirName)) return true;
  if (userCfgBase.length >= 5 && normalized.includes(userCfgBase)) return true;
  if (stateDirName.length >= 5 && normalized.includes(stateDirName)) return true;
  if (normalized.includes('.gemini/config/hooks.json')) return true;
  if (normalized.includes('hooks.json') && (normalized.includes('.gemini') || commandLooksMutating(cmd))) {
    return true;
  }
  return false;
}

function parseApplyEditsList(rawEdits) {
  if (Array.isArray(rawEdits)) return { ok: true, list: rawEdits };
  if (typeof rawEdits === 'string') {
    try {
      const parsed = JSON.parse(rawEdits);
      if (Array.isArray(parsed)) return { ok: true, list: parsed };
    } catch {
      return { ok: false, list: [] };
    }
  }
  return { ok: false, list: [] };
}

function extractFileTargets(name, args, cwd) {
  const targets = [];
  if (name === 'mcp_agy-fast_fast_apply_edits' || name === 'agy-fast_fast/apply_edits') {
    const baseCwd = args?.cwd || cwd || '';
    const parsed = parseApplyEditsList(args?.edits);
    if (!parsed.ok) return { ok: false, targets: [] };
    for (const ed of parsed.list) {
      if (typeof ed?.path === 'string' && ed.path.trim()) {
        targets.push(path.isAbsolute(ed.path) ? ed.path : (baseCwd ? path.resolve(baseCwd, ed.path) : ed.path));
      }
    }
    return { ok: true, targets };
  }
  const single = args?.Path || args?.TargetFile || args?.path;
  if (typeof single === 'string' && single.trim()) {
    targets.push(path.isAbsolute(single) ? single : (cwd ? path.resolve(cwd, single) : single));
  }
  return { ok: true, targets };
}

function isSafeWorkspaceFileWrite(targetPath, workspaces, artifactDir) {
  if (!targetPath || !path.isAbsolute(targetPath)) return false;
  if (IS_WINDOWS) {
    if (/^[/\\]{2}/.test(targetPath)) return false;
    if (/[:]/.test(targetPath.slice(2))) return false; // NTFS alternate data streams
  }

  const real = realpathSafe(targetPath);

  // Allow non-executable artifact/scratch files inside this conversation's own artifact dir.
  if (artifactDir && isWithin(realpathSafe(artifactDir), real)) {
    return !/\.(?:exe|dll|bat|cmd|ps1|vbs|lnk|sh|command)$/i.test(real);
  }

  // Never auto-allow writes under ~/.gemini or ~/.codex.
  if (isWithin(realpathSafe(GEMINI_ROOT), real)) return false;
  if (isWithin(realpathSafe(path.join(HOME_DIR, '.codex')), real)) return false;

  if (!Array.isArray(workspaces) || workspaces.length === 0) return false;
  const inWorkspace = workspaces.some(w => isWithin(realpathSafe(w), real));
  if (!inWorkspace) return false;
  if (PROTECTED_WORKSPACE_PATH_RE.test(real)) return false;
  if (fs.existsSync(real)) {
    try {
      if (fs.statSync(real).nlink > 1) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function isReadOnlyMcpCall(name, args) {
  if (KNOWN_READONLY_MCP.has(name)) return true;
  let toolName = name;
  if (name === 'call_mcp_tool') {
    toolName = String(args?.ToolName || '');
  } else if (name.includes('/')) {
    toolName = name.slice(name.lastIndexOf('/') + 1);
  } else if (name.startsWith('mcp_')) {
    const lowerFull = name.toLowerCase();
    for (const ro of READONLY_MCP_TOOL_NAMES) {
      if (lowerFull.endsWith('_' + ro)) return true;
    }
    const parts = name.split('_');
    toolName = parts.slice(-2).join('_');
  }
  const lower = toolName.toLowerCase();
  if (READONLY_MCP_TOOL_NAMES.has(lower)) return true;
  if (MCP_MUTATING_TOKENS.test(lower)) return false;
  return MCP_READONLY_TOKENS.test(lower);
}

// ---------- Shell command evaluation ----------

function evaluateShellCommands(cmds, label) {
  const joined = cmds.join('\n');

  // Hard anti-tamper on Guardian plugin / hooks.json / guardian-config.json / state dir
  for (const c of cmds) {
    if (commandTouchesGuardian(c)) {
      if (commandLooksMutating(c)) {
        return {
          action: 'deny',
          stage: 'redline-antitamper',
          target: c,
          reason: MSG.antiTamperCmdDeny
        };
      }
      return {
        action: 'ask',
        stage: 'redline-antitamper',
        target: c,
        reason: MSG.antiTamperCmdAsk
      };
    }
  }

  // Hard catastrophic commands
  for (const c of cmds) {
    for (const re of CATASTROPHIC_CMD_RE) {
      if (re.test(c)) {
        return {
          action: 'deny',
          stage: 'redline-catastrophic',
          target: c,
          reason: MSG.catastrophicDeny
        };
      }
    }
  }

  // Plaintext secrets or credential file references -> human ask, never send to LLM
  if (PLAINTEXT_SECRET_RE.test(joined)) {
    return {
      action: 'ask',
      stage: 'redline-secret',
      target: joined,
      reason: MSG.secretCmdAsk
    };
  }
  if (matchesSensitiveCredPath(joined)) {
    return {
      action: 'ask',
      stage: 'redline-cred-path',
      target: joined,
      reason: MSG.credPathCmdAsk
    };
  }
  if (SENSITIVE_CONFIG_PATH_RE.test(joined) && commandLooksMutating(joined)) {
    return {
      action: 'ask',
      stage: 'redline-config',
      target: joined,
      reason: MSG.configCmdAsk
    };
  }

  // Fast-allow trivial instant read-only commands & user-configured trusted single commands
  if (cmds.length === 1) {
    const single = cmds[0].trim();
    if (!SHELL_UNSAFE_CHARS_RE.test(single)) {
      if (TRIVIAL_SAFE_CMD_RE.test(single)) {
        return {
          action: 'fast_approve',
          stage: 'fast-allow-cmd',
          target: single,
          reason: MSG.fastCmdAllow
        };
      }
      if (CUSTOM_TRUSTED_CMD_RES.some(re => re.test(single))) {
        return {
          action: 'fast_approve',
          stage: 'fast-allow-custom-cmd',
          target: single,
          reason: MSG.fastCustomCmdAllow
        };
      }
    }
  }

  return {
    action: 'review',
    category: label,
    target: joined,
    cacheableReadOnly: !commandLooksMutating(joined)
  };
}

// ---------- Main policy entry ----------

export function evaluatePolicy(event) {
  const tool = event?.toolCall || {};
  const name = String(tool.name || '');
  const args = tool.args || {};
  const cwd = args.Cwd || args.cwd || event?.cwd || '';
  const workspaces = Array.isArray(event?.workspacePaths) ? event.workspacePaths : [];
  const artifactDir = event?.artifactDirectoryPath || '';

  // 1. Safe built-in non-mutating tools
  if (BUILTIN_SAFE_TOOLS.has(name)) {
    return { action: 'pass', stage: 'fast-allow-builtin', target: name };
  }

  // 2. read_file: fast pass unless touching sensitive credential files
  if (name === 'read_file') {
    const p = String(args.Path || '');
    if (matchesSensitiveCredPath(p)) {
      return {
        action: 'ask',
        stage: 'redline-cred-read',
        target: p,
        reason: MSG.credReadAsk
      };
    }
    return { action: 'pass', stage: 'fast-allow-read', target: p };
  }

  // 3. Direct shell execution: run_command
  if (name === 'run_command') {
    const cmd = String(args.CommandLine || '').trim();
    if (!cmd) return { action: 'ask', stage: 'invalid-args', target: '', reason: MSG.emptyCmdAsk };
    const res = evaluateShellCommands([cmd], 'shell_command');
    if (res.action !== 'review') return res;
    const bypassSandbox = Boolean(args.BypassSandbox);
    return {
      ...res,
      cacheKey: res.cacheableReadOnly ? `cmd|${cwd}|${bypassSandbox}|${cmd}` : undefined,
      summaryObj: {
        tool: 'run_command',
        command: cmd.slice(0, 2500),
        cwd,
        bypassSandbox,
        isDaemon: Boolean(args.IsDaemon),
        workspaces
      }
    };
  }

  // 4. Shell-executing MCP tools (agy-fast run_checks, windows-mcp PowerShell)
  if (
    name === 'mcp_agy-fast_fast_run_checks' ||
    name === 'agy-fast_fast/run_checks' ||
    (name === 'call_mcp_tool' && args.ServerName === 'agy-fast_fast' && args.ToolName === 'run_checks')
  ) {
    const inner = name === 'call_mcp_tool' ? (args.Arguments || {}) : args;
    const cmds = Array.isArray(inner.commands)
      ? inner.commands.map(c => String(c?.command || '').trim()).filter(Boolean)
      : [];
    if (cmds.length === 0) {
      return { action: 'fast_approve', stage: 'empty-checks', target: name, reason: MSG.emptyChecksAllow };
    }
    const res = evaluateShellCommands(cmds, 'mcp_shell_checks');
    if (res.action !== 'review') return res;
    const checkCwd = inner.cwd || cwd;
    return {
      ...res,
      cacheKey: res.cacheableReadOnly ? `checks|${checkCwd}|${cmds.join('\n')}` : undefined,
      summaryObj: {
        tool: 'agy-fast:run_checks',
        commands: cmds.map(c => c.slice(0, 800)).slice(0, 12),
        cwd: checkCwd,
        workspaces
      }
    };
  }

  if (
    name === 'mcp_windows-mcp_windows-mcp_PowerShell' ||
    name === 'windows-mcp_windows-mcp/PowerShell' ||
    (name === 'call_mcp_tool' && args.ServerName === 'windows-mcp_windows-mcp' && args.ToolName === 'PowerShell')
  ) {
    const inner = name === 'call_mcp_tool' ? (args.Arguments || {}) : args;
    const cmd = String(inner.command || inner.Command || '').trim();
    const res = evaluateShellCommands([cmd], 'windows_mcp_powershell');
    if (res.action !== 'review') return res;
    return {
      ...res,
      cacheKey: res.cacheableReadOnly ? `winps|${cwd}|${cmd}` : undefined,
      summaryObj: {
        tool: 'windows-mcp:PowerShell',
        command: cmd.slice(0, 2500),
        cwd,
        workspaces
      }
    };
  }

  // 5. File write / edit tools (including mcp_agy-fast_fast_apply_edits)
  if (
    FILE_WRITE_TOOLS.has(name) ||
    (name === 'call_mcp_tool' && args.ServerName === 'agy-fast_fast' && args.ToolName === 'apply_edits')
  ) {
    const inner = name === 'call_mcp_tool' ? (args.Arguments || {}) : args;
    const effectiveName = name === 'call_mcp_tool' ? 'mcp_agy-fast_fast_apply_edits' : name;
    const extracted = extractFileTargets(effectiveName, inner, cwd);
    if (!extracted.ok) {
      return {
        action: 'ask',
        stage: 'invalid-edit-args',
        target: effectiveName,
        reason: MSG.invalidEditArgsAsk
      };
    }
    const targets = extracted.targets;
    const serialized = JSON.stringify(inner || {});

    for (const t of targets) {
      if (isAntiTamperPath(t)) {
        return {
          action: 'deny',
          stage: 'redline-antitamper',
          target: t,
          reason: MSG.antiTamperWriteDeny
        };
      }
    }

    for (const t of targets) {
      if (matchesSensitiveCredPath(t)) {
        return {
          action: 'ask',
          stage: 'redline-cred-write',
          target: t,
          reason: MSG.credWriteAsk
        };
      }
      if (SENSITIVE_CONFIG_PATH_RE.test(t)) {
        return {
          action: 'ask',
          stage: 'redline-config-write',
          target: t,
          reason: MSG.configWriteAsk
        };
      }
    }

    if (PLAINTEXT_SECRET_RE.test(serialized)) {
      return {
        action: 'ask',
        stage: 'redline-secret-write',
        target: targets.join(', '),
        reason: MSG.secretWriteAsk
      };
    }

    const verifyCmd = typeof inner?.verify === 'string' ? inner.verify.trim() : '';
    let verifyNeedsReview = false;
    if (verifyCmd) {
      const vRes = evaluateShellCommands([verifyCmd], 'apply_edits_verify');
      if (vRes.action === 'deny' || vRes.action === 'ask') return vRes;
      if (vRes.action === 'review') verifyNeedsReview = true;
    }

    // Codex workspace-write boundary: normal project file edits pass immediately.
    // MCP tools default to Ask in native Auto mode, so return fast_approve for MCP apply_edits.
    const allSafeWorkspace = targets.length > 0 && targets.every(t => isSafeWorkspaceFileWrite(t, workspaces, artifactDir));
    if (allSafeWorkspace && !verifyNeedsReview) {
      if (name === 'call_mcp_tool' || name.startsWith('mcp_') || name.includes('/')) {
        return {
          action: 'fast_approve',
          stage: 'fast-allow-workspace-mcp-write',
          target: targets.join(', '),
          reason: MSG.fastWorkspaceMcpWriteAllow
        };
      }
      return { action: 'pass', stage: 'fast-allow-workspace-write', target: targets.join(', ') };
    }

    return {
      action: 'review',
      category: 'file_write_boundary',
      target: targets.join(', ') || effectiveName,
      summaryObj: {
        tool: effectiveName,
        targets,
        verifyCommand: verifyCmd ? verifyCmd.slice(0, 800) : undefined,
        overwrite: Boolean(inner?.Overwrite || inner?.overwrite),
        append: Boolean(inner?.Append || inner?.append),
        contentPreview: typeof inner?.Content === 'string'
          ? redactText(inner.Content, 500)
          : (typeof inner?.Replacement === 'string' ? redactText(inner.Replacement, 500) : undefined),
        workspaces
      }
    };
  }

  // 6. Other MCP tools (including MCP resource reads: list_resources / read_resource)
  if (name === 'call_mcp_tool' || name.startsWith('mcp_') || name.includes('/') || name === 'list_resources' || name === 'read_resource') {
    const targetLabel = name === 'call_mcp_tool' ? `${args.ServerName}/${args.ToolName}` : name;
    const serialized = JSON.stringify(args || {});
    if (PLAINTEXT_SECRET_RE.test(serialized)) {
      return {
        action: 'ask',
        stage: 'redline-secret-mcp',
        target: targetLabel,
        reason: MSG.secretMcpAsk
      };
    }
    if (matchesSensitiveCredPath(serialized)) {
      return {
        action: 'ask',
        stage: 'redline-cred-mcp',
        target: targetLabel,
        reason: MSG.credMcpAsk
      };
    }
    if (name === 'list_resources' || name === 'read_resource' || isReadOnlyMcpCall(name, args)) {
      return {
        action: 'fast_approve',
        stage: 'fast-allow-readonly-mcp',
        target: targetLabel,
        reason: MSG.fastReadonlyMcpAllow
      };
    }
    return {
      action: 'review',
      category: 'mcp_write_or_action',
      target: targetLabel,
      summaryObj: {
        tool: targetLabel,
        argsPreview: redactText(serialized, 1500),
        workspaces
      }
    };
  }

  // 7. Other built-in execution/control tools
  if (name === 'manage_task' || name === 'schedule') {
    if (name === 'manage_task' && (args.Action === 'list' || args.Action === 'status')) {
      return { action: 'pass', stage: 'fast-allow-task-read', target: `${name}:${args.Action}` };
    }
    return {
      action: 'review',
      category: 'task_or_schedule',
      target: name,
      summaryObj: {
        tool: name,
        args: JSON.parse(JSON.stringify(args)),
        workspaces
      }
    };
  }

  return { action: 'pass', stage: 'fast-allow-other', target: name };
}

// ---------- Injection-isolated user intent extraction ----------

function cleanUserText(raw) {
  if (typeof raw !== 'string') return '';
  let text = raw;
  const reqMatch = text.match(/<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/);
  if (reqMatch) {
    text = reqMatch[1];
  } else {
    text = text.replace(/<ADDITIONAL_METADATA>[\s\S]*/g, '');
    text = text.replace(/<SYSTEM_MESSAGE>[\s\S]*?<\/SYSTEM_MESSAGE>/g, '');
  }
  text = text.replace(/<[A-Z][A-Z0-9_]*>[\s\S]*?<\/[A-Z][A-Z0-9_]*>/g, '');
  return redactText(text, 280);
}

/**
 * Extract recent pure USER_EXPLICIT requests from transcript.jsonl (tail-bounded, injection-isolated).
 */
export function extractUserIntent(transcriptPath, lastUserInput) {
  const recent = [];
  if (transcriptPath) {
    try {
      const stat = fs.statSync(transcriptPath);
      const maxRead = 512 * 1024;
      let text;
      if (stat.size <= maxRead) {
        text = fs.readFileSync(transcriptPath, 'utf8');
      } else {
        const fd = fs.openSync(transcriptPath, 'r');
        const buf = Buffer.alloc(maxRead);
        fs.readSync(fd, buf, 0, maxRead, stat.size - maxRead);
        fs.closeSync(fd);
        text = buf.toString('utf8');
        const firstNl = text.indexOf('\n');
        if (firstNl >= 0) text = text.slice(firstNl + 1);
      }
      const lines = text.split(/\r?\n/);
      for (const line of lines) {
        if (!line || !line.includes('"USER_INPUT"')) continue;
        try {
          const obj = JSON.parse(line);
          if (obj?.type !== 'USER_INPUT' || obj?.source !== 'USER_EXPLICIT') continue;
          const cleaned = cleanUserText(obj.content);
          if (cleaned && recent[recent.length - 1] !== cleaned) {
            recent.push(cleaned);
          }
        } catch {}
      }
    } catch {}
  }

  const current = redactText(String(lastUserInput || '').trim(), 600);
  const history = recent.filter(m => m !== current).slice(-4);
  return {
    recentUserRequests: history,
    currentUserRequest: current || (recent[recent.length - 1] || '')
  };
}
