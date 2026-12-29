import fs from 'node:fs';
import path from 'node:path';
import {
  AGY_APP_DIR,
  AGY_CLI_DIR,
  AGY_IDE_DIR,
  IS_WINDOWS,
  isWithin,
  normPathForCompare
} from './config.mjs';
import { redactText } from './audit.mjs';
import { MSG } from './i18n.mjs';

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const CHUNK_SIZE = 512 * 1024;
const DEFAULT_MAX_SCAN_BYTES = 16 * 1024 * 1024;

export function isSubagentEvent(event) {
  const rootId = String(event?.rootConversationId || '').trim();
  const convId = String(event?.conversationId || '').trim();
  return Boolean(rootId && convId && rootId.toLowerCase() !== convId.toLowerCase());
}

/**
 * Safely locate the root conversation's transcript.jsonl for a subagent event.
 * Never trusts arbitrary paths: validates rootConversationId as a strict UUID and
 * enforces boundary containment under a brain directory.
 */
export function resolveRootTranscriptPath(event) {
  const rootId = String(event?.rootConversationId || '').trim();
  if (!UUID_RE.test(rootId)) return '';

  const triedBrainDirs = new Set();
  const tryBrainDir = brainDir => {
    if (!brainDir) return '';
    const key = normPathForCompare(brainDir);
    if (triedBrainDirs.has(key)) return '';
    triedBrainDirs.add(key);

    const candidate = path.join(brainDir, rootId, '.system_generated', 'logs', 'transcript.jsonl');
    if (!isWithin(brainDir, candidate)) return '';
    try {
      if (fs.existsSync(candidate)) return candidate;
    } catch {}
    return '';
  };

  // 1. Prefer the brain directory inferred from event.transcriptPath (works for App, CLI, IDE, custom dirs & tests).
  const tp = String(event?.transcriptPath || '').trim();
  if (tp) {
    try {
      let cur = path.dirname(path.resolve(tp));
      for (let depth = 0; depth < 8; depth++) {
        const base = path.basename(cur);
        if (IS_WINDOWS ? base.toLowerCase() === 'brain' : base === 'brain') {
          const found = tryBrainDir(cur);
          if (found) return found;
          break;
        }
        const parent = path.dirname(cur);
        if (parent === cur) break;
        cur = parent;
      }
    } catch {}
  }

  // 2. Fall back to standard Antigravity App / CLI / IDE brain directories.
  for (const dir of [AGY_APP_DIR, AGY_CLI_DIR, AGY_IDE_DIR]) {
    const found = tryBrainDir(path.join(dir, 'brain'));
    if (found) return found;
  }

  return '';
}

export function extractRawUserRequest(raw) {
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
  return text.trim();
}

export function cleanUserText(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = redactText(extractRawUserRequest(raw), 280);
  if (cleaned) return cleaned;

  // Image-only or attachment-only user turns have empty <USER_REQUEST>; emit a fixed
  // injection-safe placeholder based strictly on the host metadata count.
  if (raw.includes('<ADDITIONAL_METADATA>')) {
    const imgMatch = raw.match(/The user has uploaded (\d+) image\(s\)/i);
    if (imgMatch) return MSG.uploadedImages(Number(imgMatch[1]));
    const fileMatch = raw.match(/The user has uploaded (\d+) file\(s\)/i);
    if (fileMatch) return MSG.uploadedFiles(Number(fileMatch[1]));
  }
  return '';
}

function parseUserMessagesFromText(text, rawMode) {
  const msgs = [];
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    if (!line || !line.includes('"USER_INPUT"')) continue;
    try {
      const obj = JSON.parse(line);
      if (obj?.type !== 'USER_INPUT' || obj?.source !== 'USER_EXPLICIT') continue;
      const val = rawMode ? extractRawUserRequest(obj.content) : cleanUserText(obj.content);
      if (val && msgs[msgs.length - 1] !== val) {
        msgs.push(val);
      }
    } catch {}
  }
  return msgs;
}

/**
 * Scan transcript.jsonl backwards in 512 KB chunks (up to maxScanBytes) to collect
 * the most recent pure USER_INPUT / USER_EXPLICIT messages in chronological order.
 * Splits strictly on 0x0A newlines so UTF-8 multi-byte sequences and chunk-straddling
 * lines are never broken, and closes the file descriptor inside try/finally.
 */
export function scanTranscriptUserMessages(
  transcriptPath,
  { maxMessages = 6, maxScanBytes = DEFAULT_MAX_SCAN_BYTES, rawMode = false } = {}
) {
  if (!transcriptPath) return [];
  let fd;
  try {
    const stat = fs.statSync(transcriptPath);
    if (!stat.isFile() || stat.size === 0) return [];

    if (stat.size <= CHUNK_SIZE) {
      const text = fs.readFileSync(transcriptPath, 'utf8');
      const msgs = parseUserMessagesFromText(text, rawMode);
      return msgs.length > maxMessages ? msgs.slice(-maxMessages) : msgs;
    }

    fd = fs.openSync(transcriptPath, 'r');
    const buf = Buffer.alloc(CHUNK_SIZE);
    let end = stat.size;
    let scanned = 0;
    let collected = [];

    while (end > 0 && scanned < maxScanBytes && collected.length < maxMessages) {
      const start = Math.max(0, end - CHUNK_SIZE);
      const len = end - start;
      const bytesRead = fs.readSync(fd, buf, 0, len, start);
      if (bytesRead <= 0) break;

      const view = bytesRead === len ? buf : buf.subarray(0, bytesRead);
      let chunkStr = '';
      let nextEnd = start;

      if (start > 0) {
        const firstNl = view.indexOf(0x0a);
        if (firstNl === -1) {
          // Single line exceeds CHUNK_SIZE (e.g., giant tool output); step past it.
          scanned += bytesRead;
          end = start;
          continue;
        }
        chunkStr = view.subarray(firstNl + 1).toString('utf8');
        nextEnd = start + firstNl;
      } else {
        chunkStr = view.toString('utf8');
        nextEnd = 0;
      }

      scanned += end - nextEnd;
      const chunkMsgs = parseUserMessagesFromText(chunkStr, rawMode);
      if (chunkMsgs.length > 0) {
        if (collected.length > 0 && chunkMsgs[chunkMsgs.length - 1] === collected[0]) {
          chunkMsgs.pop();
        }
        collected = chunkMsgs.concat(collected);
      }
      end = nextEnd;
    }

    return collected.length > maxMessages ? collected.slice(-maxMessages) : collected;
  } catch {
    return [];
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

export function readLatestUserExplicitRaw(transcriptPath) {
  const msgs = scanTranscriptUserMessages(transcriptPath, { maxMessages: 1, rawMode: true });
  return msgs.length > 0 ? msgs[msgs.length - 1] : '';
}

/**
 * Extract recent pure USER_EXPLICIT requests from transcript.jsonl (injection-isolated).
 * When the active transcript contains no USER_EXPLICIT messages (e.g., subagents spawned
 * via /boost or invoke_subagent), falls back strictly to the root conversation's
 * USER_EXPLICIT messages—never parsing SYSTEM_MESSAGE or agent delegation prompts.
 */
export function extractUserIntent(transcriptPath, lastUserInput, rootTranscriptPath = '') {
  let recent = transcriptPath ? scanTranscriptUserMessages(transcriptPath, { maxMessages: 6 }) : [];

  if (
    recent.length === 0 &&
    rootTranscriptPath &&
    normPathForCompare(rootTranscriptPath) !== normPathForCompare(transcriptPath || '')
  ) {
    recent = scanTranscriptUserMessages(rootTranscriptPath, { maxMessages: 6 });
  }

  const explicitCurrent = redactText(String(lastUserInput || '').trim(), 600);
  const effectiveCurrent = explicitCurrent || (recent[recent.length - 1] || '');
  const history = recent.filter(m => m !== effectiveCurrent).slice(-4);
  return {
    recentUserRequests: history,
    currentUserRequest: effectiveCurrent
  };
}
