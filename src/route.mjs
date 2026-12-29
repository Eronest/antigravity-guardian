import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AGY_APP_DIR,
  AGY_CLI_DIR,
  AGY_CONFIG_DIR,
  AGY_IDE_DIR,
  TOGGLES_DIR,
  ensureStateDir,
  isWithin,
  normPathForCompare
} from './config.mjs';
import {
  isSubagentEvent,
  readLatestUserExplicitRaw,
  resolveRootTranscriptPath
} from './transcript.mjs';

export { isWithin, normPathForCompare };

function readJsonSafe(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function readTextSafe(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return '';
  }
}

function extractPbtxtPreset(pbtxt) {
  if (!pbtxt) return null;
  // Strip quoted string literals before matching enum field.
  const override = pbtxt.replace(/"(?:\\.|[^"\\])*"/g, '""').match(/\bpermission_preset:\s*(\w+)/)?.[1];
  return override && override !== 'AGENT_PERMISSION_PRESET_UNSPECIFIED' ? override : null;
}

function matchProjectPreset(workspaces, projects) {
  if (!Array.isArray(workspaces) || workspaces.length === 0 || !Array.isArray(projects) || projects.length === 0) {
    return { matched: false, preset: null };
  }
  const normWorkspaces = workspaces.map(normPathForCompare);
  const modes = new Set();
  for (const p of projects) {
    const mode = p?.settings?.permissionPreset;
    if (!mode || mode === 'AGENT_PERMISSION_PRESET_UNSPECIFIED') continue;
    const resources = p?.projectResources?.resources;
    if (!Array.isArray(resources)) continue;
    const matched = resources.some(r => {
      if (!r?.folderUri?.startsWith('file:')) return false;
      try {
        const fp = normPathForCompare(fileURLToPath(r.folderUri));
        return normWorkspaces.includes(fp);
      } catch {
        return false;
      }
    });
    if (matched) {
      modes.add(mode);
      if (modes.size > 1) return { matched: true, preset: null };
    }
  }
  if (modes.size === 1) return { matched: true, preset: [...modes][0] };
  return { matched: false, preset: null };
}

export function resolveAppPreset(pbtxt, workspaces, projects, globalPreset) {
  const convPreset = extractPbtxtPreset(pbtxt);
  if (convPreset) return convPreset;
  const proj = matchProjectPreset(workspaces, projects);
  if (proj.matched) return proj.preset;
  return globalPreset || null;
}

function loadProjectsLazy() {
  const projectsDir = path.join(AGY_CONFIG_DIR, 'projects');
  const projects = [];
  try {
    for (const f of fs.readdirSync(projectsDir)) {
      if (!f.endsWith('.json')) continue;
      const parsed = readJsonSafe(path.join(projectsDir, f));
      if (parsed) projects.push(parsed);
    }
  } catch {}
  return projects;
}

const TOGGLE_OFF_RE = /^(?:【关闭帮我审批】|\[guardian\s+off\])/i;
const TOGGLE_ON_RE = /^(?:【帮我审批】|\[guardian\s+on\])/i;

export function resolveRoute(event) {
  const id = event?.rootConversationId || event?.conversationId || '';
  let input = String(event?.lastUserInput || '').trim();
  const validId = /^[a-f0-9-]{32,40}$/i.test(id);

  // Subagents spawned via /boost or invoke_subagent arrive with empty lastUserInput;
  // check the root conversation's latest explicit user request for manual toggles.
  if (!input && validId && isSubagentEvent(event)) {
    const rootTp = resolveRootTranscriptPath(event);
    if (rootTp) input = readLatestUserExplicitRaw(rootTp);
  }

  // Optional per-conversation manual toggle (bilingual: 【帮我审批】 / [guardian on])
  if (validId) {
    const toggleFile = path.join(TOGGLES_DIR, `${id}.on`);
    if (TOGGLE_OFF_RE.test(input)) {
      try { fs.rmSync(toggleFile, { force: true }); } catch {}
      return { mode: 'native', source: 'manual-off' };
    }
    if (TOGGLE_ON_RE.test(input)) {
      try {
        ensureStateDir();
        fs.mkdirSync(TOGGLES_DIR, { recursive: true, mode: 0o700 });
        fs.writeFileSync(toggleFile, '1', { encoding: 'utf8', mode: 0o600 });
      } catch {}
      return { mode: 'auto', source: 'manual-on' };
    }
    if (fs.existsSync(toggleFile)) {
      return { mode: 'auto', source: 'manual-on' };
    }
  }

  // CLI session routing
  if (event?.transcriptPath && isWithin(AGY_CLI_DIR, event.transcriptPath)) {
    const cliSettings = readJsonSafe(path.join(AGY_CLI_DIR, 'settings.json')) || {};
    const toolPerm = cliSettings.toolPermission || '';
    if (toolPerm === 'always-proceed' || toolPerm === 'strict') {
      return { mode: 'native', source: `cli:${toolPerm}` };
    }
    const agentMode = cliSettings.agentMode;
    if (agentMode === 'auto' || agentMode === undefined) {
      return { mode: 'auto', source: 'cli:auto' };
    }
    return { mode: 'native', source: `cli:${agentMode || 'default'}` };
  }

  // Antigravity App / IDE routing with strict I/O short-circuit:
  // 1. Conversation override (1 syscall — skips reading projects/* & config.json)
  if (validId) {
    const baseDir = event?.transcriptPath && isWithin(AGY_IDE_DIR, event.transcriptPath)
      ? AGY_IDE_DIR
      : AGY_APP_DIR;
    const pbtxt = readTextSafe(path.join(baseDir, 'annotations', `${id}.pbtxt`));
    const convPreset = extractPbtxtPreset(pbtxt);
    if (convPreset) {
      return convPreset === 'AGENT_PERMISSION_PRESET_AUTO'
        ? { mode: 'auto', source: 'app:auto' }
        : { mode: 'native', source: `app:${convPreset}` };
    }
  }

  // 2. Project preset (only scan projects/ if workspaces are present)
  const workspaces = Array.isArray(event?.workspacePaths) ? event.workspacePaths : [];
  if (workspaces.length > 0) {
    const proj = matchProjectPreset(workspaces, loadProjectsLazy());
    if (proj.matched) {
      return proj.preset === 'AGENT_PERMISSION_PRESET_AUTO'
        ? { mode: 'auto', source: 'app:auto' }
        : { mode: 'native', source: `app:${proj.preset || 'conflict'}` };
    }
  }

  // 3. Global preset fallback
  const globalCfg = readJsonSafe(path.join(AGY_CONFIG_DIR, 'config.json'));
  const globalPreset = globalCfg?.userSettings?.permissionPreset || null;
  if (globalPreset === 'AGENT_PERMISSION_PRESET_AUTO') {
    return { mode: 'auto', source: 'app:auto' };
  }
  return { mode: 'native', source: `app:${globalPreset || 'unknown'}` };
}
