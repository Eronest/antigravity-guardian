import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const IS_WINDOWS = process.platform === 'win32';
export const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const HOME_DIR = os.homedir();
export const GEMINI_ROOT = process.env.GEMINI_HOME
  ? path.resolve(process.env.GEMINI_HOME)
  : path.join(HOME_DIR, '.gemini');
export const AGY_APP_DIR = path.join(GEMINI_ROOT, 'antigravity');
export const AGY_CLI_DIR = path.join(GEMINI_ROOT, 'antigravity-cli');
export const AGY_IDE_DIR = path.join(GEMINI_ROOT, 'antigravity-ide');
export const AGY_CONFIG_DIR = path.join(GEMINI_ROOT, 'config');

export function normPathForCompare(p) {
  try {
    const resolved = path.resolve(p);
    return IS_WINDOWS ? resolved.toLowerCase() : resolved;
  } catch {
    const raw = String(p || '');
    return IS_WINDOWS ? raw.toLowerCase() : raw;
  }
}

export function isWithin(folder, target) {
  try {
    const base = normPathForCompare(folder);
    const dest = normPathForCompare(target);
    const rel = path.relative(base, dest);
    return !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep);
  } catch {
    return false;
  }
}

// Runtime state lives strictly outside the plugin directory so plugin upgrades never wipe logs
// and read-only plugin installations work cleanly.
export const STATE_DIR = process.env.AGY_GUARDIAN_STATE_DIR
  ? path.resolve(process.env.AGY_GUARDIAN_STATE_DIR)
  : path.join(GEMINI_ROOT, 'guardian-state');
export const TOGGLES_DIR = path.join(STATE_DIR, 'toggles');

// Optional user customization file (protected by Layer 2 anti-tamper redline).
export const USER_CONFIG_FILE = process.env.AGY_GUARDIAN_CONFIG
  ? path.resolve(process.env.AGY_GUARDIAN_CONFIG)
  : path.join(GEMINI_ROOT, 'guardian-config.json');

export const DAEMON_VERSION = '3.0';
export const DAEMON_STATE_FILE = path.join(STATE_DIR, 'daemon.json');
export const DAEMON_LOCK_FILE = path.join(STATE_DIR, 'daemon.lock');
export const AUDIT_LOG_FILE = path.join(STATE_DIR, 'audit.jsonl');
export const AUDIT_PREV_FILE = path.join(STATE_DIR, 'audit.prev.jsonl');
export const AUDIT_MAX_BYTES = 2 * 1024 * 1024;

function loadUserConfig() {
  try {
    const raw = fs.readFileSync(USER_CONFIG_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {}
  return {};
}

export const USER_CONFIG = loadUserConfig();

function toPositiveNumber(val, fallback, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return n;
}

function toStringArray(val, maxItems = 64, maxLen = 300) {
  if (!Array.isArray(val)) return [];
  const out = [];
  for (const item of val) {
    if (typeof item === 'string' && item.trim() && item.length <= maxLen) {
      out.push(item.trim());
      if (out.length >= maxItems) break;
    }
  }
  return out;
}

function detectLanguage() {
  const explicit = String(process.env.AGY_GUARDIAN_LANG || USER_CONFIG.language || 'auto')
    .trim()
    .toLowerCase();
  if (explicit === 'zh' || explicit.startsWith('zh-') || explicit.startsWith('zh_')) return 'zh';
  if (explicit === 'en' || explicit.startsWith('en-') || explicit.startsWith('en_')) return 'en';
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale || '';
    if (/^zh\b/i.test(intlLocale)) return 'zh';
  } catch {}
  const envLocale = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || '';
  if (/^zh\b/i.test(envLocale)) return 'zh';
  return 'en';
}

export function resolveAgyBinary() {
  const override = String(process.env.AGY_BIN || USER_CONFIG.agyBin || '').trim();
  if (override) return override;

  const candidates = [];
  if (IS_WINDOWS) {
    const localAppData = process.env.LOCALAPPDATA || path.join(HOME_DIR, 'AppData', 'Local');
    candidates.push(
      path.join(localAppData, 'agy', 'bin', 'agy.exe'),
      path.join(localAppData, 'Programs', 'antigravity', 'bin', 'agy.exe'),
      path.join(HOME_DIR, '.agy', 'bin', 'agy.exe')
    );
  } else {
    candidates.push(
      path.join(HOME_DIR, '.local', 'bin', 'agy'),
      path.join(HOME_DIR, '.agy', 'bin', 'agy'),
      '/opt/homebrew/bin/agy',
      '/usr/local/bin/agy',
      '/usr/bin/agy'
    );
  }

  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return c;
    } catch {}
  }

  const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const binNames = IS_WINDOWS ? ['agy.exe', 'agy.cmd', 'agy.bat'] : ['agy'];
  for (const dir of pathDirs) {
    for (const name of binNames) {
      const full = path.join(dir, name);
      try {
        if (fs.existsSync(full)) return full;
      } catch {}
    }
  }

  return IS_WINDOWS ? 'agy.exe' : 'agy';
}

export function ensureStateDir() {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  } catch {}
}

export const AGY_BIN = resolveAgyBinary();
export const LANG_CODE = detectLanguage();
export const MODEL_SLUG = String(
  process.env.AGY_GUARDIAN_MODEL || USER_CONFIG.model || 'gemini-helium-low'
).trim();

export const DAEMON_IDLE_TTL_MS = toPositiveNumber(USER_CONFIG.idleTtlMinutes, 15, 1, 240) * 60 * 1000;
export const WORKER_MAX_REVIEWS = toPositiveNumber(USER_CONFIG.workerMaxReviews, 12, 1, 100);
export const WORKER_MAX_TOKENS = toPositiveNumber(USER_CONFIG.workerMaxTokens, 64000, 16000, 200000);
export const WORKER_INIT_TIMEOUT_MS = toPositiveNumber(USER_CONFIG.initTimeoutMs, 35000, 5000, 60000);
export const REVIEW_REQUEST_TIMEOUT_MS = toPositiveNumber(USER_CONFIG.reviewTimeoutMs, 45000, 5000, 60000);
export const DAEMON_BOOT_WAIT_MS = 5000;

export const READONLY_CACHE_TTL_MS = toPositiveNumber(USER_CONFIG.readonlyCacheTtlSeconds, 180, 0, 1800) * 1000;
export const READONLY_CACHE_MAX_ENTRIES = 64;

export const USER_TRUSTED_COMMANDS = toStringArray(USER_CONFIG.trustedCommands);
export const USER_EXTRA_READONLY_MCP = toStringArray(USER_CONFIG.extraReadonlyMcpTools);
export const USER_EXTRA_SENSITIVE_PATHS = toStringArray(USER_CONFIG.extraSensitivePaths);

// Minimal settings passed to the Guardian child agy process:
// disables user statusLine/title scripts, slash commands, history writes,
// and denies all tools at the engine level (defense-in-depth with AGY_REVIEW_CHILD=1).
export const GUARDIAN_CHILD_SETTINGS = JSON.stringify({
  disableSlashCommands: true,
  statusLine: { enabled: false },
  title: { enabled: false },
  notifications: false,
  showTips: false,
  showFeedbackSurvey: false,
  historySize: 0,
  permissions: {
    deny: [
      'run_command(*)',
      'write_file(*)',
      'edit_file(*)',
      'read_file(*)',
      'search_web(*)',
      'call_mcp_tool(*)',
      'list_resources(*)',
      'read_resource(*)'
    ]
  }
});
