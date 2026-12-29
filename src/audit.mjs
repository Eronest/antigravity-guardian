import fs from 'node:fs';
import {
  AUDIT_LOG_FILE,
  AUDIT_MAX_BYTES,
  AUDIT_PREV_FILE,
  ensureStateDir
} from './config.mjs';

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(sk-[A-Za-z0-9_-]{16,})\b/g,
  /\b(AIza[0-9A-Za-z_-]{20,})\b/g,
  /\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /(Authorization\s*:\s*Bearer\s+)[^\s"']{8,}/gi,
  /\b((?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pass|secret|token|api[_-]?key|cookie)\s*[:=]\s*["']?)[^\s"',;]{6,}/gi
];

export function redactText(text, maxLen = 320) {
  if (typeof text !== 'string') return '';
  let out = text;
  for (const re of SECRET_PATTERNS) {
    out = out.replace(re, (m, g1) => (g1 && m.startsWith(g1) && g1 !== m ? `${g1}[REDACTED]` : '[REDACTED]'));
  }
  out = out.replace(/\s+/g, ' ').trim();
  return out.length > maxLen ? out.slice(0, maxLen) + '…' : out;
}

export function appendAudit(entry) {
  try {
    ensureStateDir();
    try {
      if (fs.statSync(AUDIT_LOG_FILE).size > AUDIT_MAX_BYTES) {
        try { fs.rmSync(AUDIT_PREV_FILE, { force: true }); } catch {}
        try { fs.renameSync(AUDIT_LOG_FILE, AUDIT_PREV_FILE); } catch {}
      }
    } catch {}
    const record = {
      ts: new Date().toISOString(),
      ...entry,
      target: entry.target ? redactText(String(entry.target), 300) : undefined,
      reason: entry.reason ? redactText(String(entry.reason), 240) : undefined
    };
    fs.appendFileSync(AUDIT_LOG_FILE, JSON.stringify(record) + '\n', { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Audit log failures must never crash approval flow.
  }
}
