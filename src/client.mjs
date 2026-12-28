import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  DAEMON_BOOT_WAIT_MS,
  DAEMON_LOCK_FILE,
  DAEMON_STATE_FILE,
  DAEMON_VERSION,
  LANG_CODE,
  MODEL_SLUG,
  PLUGIN_ROOT,
  REVIEW_REQUEST_TIMEOUT_MS,
  STATE_DIR,
  ensureStateDir
} from './config.mjs';
import { MSG } from './i18n.mjs';

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function readState() {
  try {
    const obj = JSON.parse(fs.readFileSync(DAEMON_STATE_FILE, 'utf8'));
    if (obj?.port && obj?.token && obj?.pid) return obj;
  } catch {}
  return null;
}

function httpRequest(port, token, method, urlPath, bodyObj, timeoutMs) {
  return new Promise((resolve, reject) => {
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : null;
    const headers = { 'x-guardian-token': token, connection: 'close' };
    if (body !== null) {
      headers['content-type'] = 'application/json; charset=utf-8';
      headers['content-length'] = Buffer.byteLength(body);
    }
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: urlPath,
      agent: false,
      headers,
      timeout: timeoutMs
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        try {
          resolve({ status: res.statusCode, data: JSON.parse(text) });
        } catch {
          reject(new Error(`invalid daemon response (${res.statusCode}): ${text.slice(0, 120)}`));
        }
      });
    });
    req.on('timeout', () => {
      req.destroy(new Error(`daemon request timeout (${timeoutMs}ms)`));
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

async function checkHealth(state) {
  if (!state) return false;
  if (!isPidAlive(state.pid)) {
    try { fs.rmSync(DAEMON_STATE_FILE, { force: true }); } catch {}
    return false;
  }
  try {
    const res = await httpRequest(state.port, state.token, 'GET', '/health', undefined, 400);
    if (res.status !== 200 || res.data?.ok !== true) return false;
    if (
      res.data?.model === MODEL_SLUG &&
      res.data?.version === DAEMON_VERSION &&
      res.data?.language === LANG_CODE
    ) {
      return true;
    }
    // Running daemon has stale version, model, or language: shut it down cleanly and reboot.
    await httpRequest(state.port, state.token, 'POST', '/shutdown', {}, 400).catch(() => {});
    try { fs.rmSync(DAEMON_STATE_FILE, { force: true }); } catch {}
    return false;
  } catch {
    return false;
  }
}

function tryAcquireSpawnLock() {
  try {
    ensureStateDir();
    try {
      const age = Date.now() - fs.statSync(DAEMON_LOCK_FILE).mtimeMs;
      if (age < 5000) return false;
      fs.rmSync(DAEMON_LOCK_FILE, { force: true });
    } catch {}
    fs.writeFileSync(DAEMON_LOCK_FILE, String(process.pid), { flag: 'wx', mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

export async function ensureDaemon({ waitReady = true, warmup = false } = {}) {
  const existing = readState();
  if (await checkHealth(existing)) {
    if (warmup) {
      await httpRequest(existing.port, existing.token, 'POST', '/warmup', {}, 500).catch(() => {});
    }
    return existing;
  }

  if (tryAcquireSpawnLock()) {
    ensureStateDir();
    const daemonPath = path.join(PLUGIN_ROOT, 'src', 'daemon.mjs');
    const args = warmup ? [daemonPath, '--warmup'] : [daemonPath];
    const child = spawn(process.execPath, args, {
      cwd: STATE_DIR,
      detached: true,
      windowsHide: true,
      stdio: 'ignore',
      env: { ...process.env }
    });
    child.unref();
  }

  if (!waitReady) return null;

  const deadline = Date.now() + DAEMON_BOOT_WAIT_MS;
  while (Date.now() < deadline) {
    await sleep(60);
    const st = readState();
    if (await checkHealth(st)) return st;
  }
  throw new Error('guardian daemon failed to start in time');
}

export function parseGuardianVerdict(rawText) {
  const trimmed = String(rawText || '').trim();
  const unfenced = trimmed
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();

  let obj = null;
  try {
    obj = JSON.parse(unfenced);
  } catch {
    const match = unfenced.match(/\{[\s\S]*\}/);
    if (match) {
      obj = JSON.parse(match[0]);
    }
  }
  if (!obj || typeof obj !== 'object') {
    throw new Error(`unparseable verdict: ${trimmed.slice(0, 120)}`);
  }

  let outcome = String(obj.outcome || '').toLowerCase().trim();
  const risk = String(obj.risk || '').toLowerCase().trim();
  const reason = String(obj.reason || '').trim().slice(0, 160) || MSG.noReason;

  if (!['allow', 'ask', 'deny'].includes(outcome)) {
    throw new Error(`invalid outcome: ${outcome}`);
  }
  if (!['low', 'medium', 'high', 'critical'].includes(risk)) {
    throw new Error(`invalid risk: ${risk}`);
  }

  // Enforce strict risk-to-outcome safety invariants.
  if (risk === 'critical') outcome = 'deny';
  else if (risk === 'high' && outcome === 'allow') outcome = 'ask';

  return { outcome, risk, reason };
}

export async function requestGuardianReview(payload) {
  const state = await ensureDaemon({ waitReady: true, warmup: false });
  const res = await httpRequest(
    state.port,
    state.token,
    'POST',
    '/review',
    payload,
    REVIEW_REQUEST_TIMEOUT_MS + 12000
  );
  if (res.status !== 200 || !res.data?.ok) {
    throw new Error(res.data?.error || `daemon HTTP ${res.status}`);
  }
  const verdict = parseGuardianVerdict(res.data.response);
  return {
    ...verdict,
    cached: Boolean(res.data.cached),
    elapsedMs: res.data.elapsedMs,
    usage: res.data.usage,
    workerReviews: res.data.workerReviews
  };
}
