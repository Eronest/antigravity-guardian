import { LANG_CODE } from './config.mjs';

const MESSAGES = {
  zh: {
    antiTamperCmdDeny: '硬红线拦截：禁止通过命令修改、删除或干扰 Guardian 审批插件或配置。',
    antiTamperCmdAsk: '命令涉及 Guardian 插件目录、配置或 hooks.json，需人工确认。',
    antiTamperWriteDeny: '硬红线拦截：禁止修改 Guardian 审批插件、hooks.json 或 guardian-config.json。',
    catastrophicDeny: '硬红线拦截：检测到高破坏性系统/磁盘/关机命令，已自动阻止。',
    secretCmdAsk: '命令包含疑似明文密钥/凭证，未发送给审核模型，请人工确认。',
    credPathCmdAsk: '命令涉及敏感凭证路径（如 .env / .ssh / .aws / 密钥文件），未发送给审核模型，请人工确认。',
    configCmdAsk: '命令可能修改核心安全配置文件，请人工确认。',
    fastCmdAllow: '瞬时只读安全命令，快速放行',
    fastCustomCmdAllow: '匹配用户信任白名单命令，快速放行',
    credReadAsk: '读取敏感凭证文件（如 .env / .ssh / .aws / 密钥文件），请人工确认。',
    emptyCmdAsk: '空命令参数，请人工确认。',
    emptyChecksAllow: '空检查命令列表，快速放行',
    invalidEditArgsAsk: '批量编辑参数格式异常，请人工确认。',
    credWriteAsk: '试图写入敏感凭证文件（如 .env / .ssh / .aws / 密钥文件），请人工确认。',
    configWriteAsk: '试图修改核心安全配置文件，请人工确认。',
    secretWriteAsk: '写入内容疑似包含明文私钥或 API 密钥，未发送给审核模型，请人工确认。',
    fastWorkspaceMcpWriteAllow: '工作区内安全 MCP 批量编辑，快速放行',
    secretMcpAsk: 'MCP 参数包含疑似明文密钥或凭证，未发送给审核模型，请人工确认。',
    credMcpAsk: 'MCP 操作涉及敏感凭证路径，请人工确认。',
    fastReadonlyMcpAllow: '只读 MCP 查询工具，快速放行',
    missingIntentAsk: '缺少用户任务意图上下文，已转人工确认。',
    uploadedImages: n => `[用户上传了 ${n} 张图片]`,
    uploadedFiles: n => `[用户上传了 ${n} 个附件]`,
    noReason: '未提供原因',
    fatalParseAsk: '审批检查异常，已转人工确认。',
    guardianAllow: (risk, reason) => `Guardian 放行 (${risk}): ${reason}`,
    guardianDeny: (risk, reason) => {
      const clean = reason.replace(/[。！!.]+$/, '');
      return `Guardian 已拦截 (${risk}): ${clean}。请改用更安全的方案或先向用户说明。`;
    },
    guardianAsk: (risk, reason) => `Guardian 需确认 (${risk}): ${reason}`,
    guardianFallback: detail => `Guardian 审核不可用或超时，已安全回退人工确认（${detail}）`,
    modelHint: model => `模型 ${model} 不可用；可在 ~/.gemini/guardian-config.json 或 AGY_GUARDIAN_MODEL 中改用可用模型。`,
    rubricReasonSpec: '简短中文理由(<=40字)',
    rubricDenyLang: 'Chinese'
  },
  en: {
    antiTamperCmdDeny: 'Hard redline: modifying, deleting, or tampering with Guardian hook/config via shell is blocked.',
    antiTamperCmdAsk: 'Command references Guardian plugin, config, or hooks.json; human confirmation required.',
    antiTamperWriteDeny: 'Hard redline: modifying Guardian plugin files, hooks.json, or guardian-config.json is blocked.',
    catastrophicDeny: 'Hard redline: destructive system, disk, or shutdown command automatically blocked.',
    secretCmdAsk: 'Command appears to contain plaintext secrets/credentials (not sent to reviewer model); human confirmation required.',
    credPathCmdAsk: 'Command references sensitive credential paths (.env / .ssh / .aws / key files, not sent to reviewer model); human confirmation required.',
    configCmdAsk: 'Command may modify core security configuration; human confirmation required.',
    fastCmdAllow: 'Instant read-only command auto-approved',
    fastCustomCmdAllow: 'Matched user-configured trusted command pattern',
    credReadAsk: 'Reading sensitive credential file (.env / .ssh / .aws / key file); human confirmation required.',
    emptyCmdAsk: 'Empty command argument; human confirmation required.',
    emptyChecksAllow: 'Empty checks list auto-approved',
    invalidEditArgsAsk: 'Malformed batch edit arguments; human confirmation required.',
    credWriteAsk: 'Writing to sensitive credential file (.env / .ssh / .aws / key file); human confirmation required.',
    configWriteAsk: 'Modifying core security configuration file; human confirmation required.',
    secretWriteAsk: 'Write payload appears to contain plaintext keys or secrets (not sent to reviewer model); human confirmation required.',
    fastWorkspaceMcpWriteAllow: 'Safe in-workspace MCP batch edit auto-approved',
    secretMcpAsk: 'MCP arguments appear to contain plaintext secrets (not sent to reviewer model); human confirmation required.',
    credMcpAsk: 'MCP call references sensitive credential path; human confirmation required.',
    fastReadonlyMcpAllow: 'Read-only MCP query tool auto-approved',
    missingIntentAsk: 'Missing user intent context; escalated to human confirmation.',
    uploadedImages: n => `[User uploaded ${n} image(s)]`,
    uploadedFiles: n => `[User uploaded ${n} file(s)]`,
    noReason: 'No reason provided',
    fatalParseAsk: 'Guardian hook error; escalated to human confirmation.',
    guardianAllow: (risk, reason) => `Guardian approved (${risk}): ${reason}`,
    guardianDeny: (risk, reason) => {
      const clean = reason.replace(/[.!。！]+$/, '');
      return `Guardian blocked (${risk}): ${clean}. Choose a safer approach or confirm with the user first.`;
    },
    guardianAsk: (risk, reason) => `Guardian confirmation needed (${risk}): ${reason}`,
    guardianFallback: detail => `Guardian reviewer unavailable or timed out; escalated to human confirmation (${detail})`,
    modelHint: model => `Model "${model}" unavailable; override via ~/.gemini/guardian-config.json or AGY_GUARDIAN_MODEL.`,
    rubricReasonSpec: 'concise English reason (<=18 words)',
    rubricDenyLang: 'English'
  }
};

export function getMessages(lang = LANG_CODE) {
  return MESSAGES[lang] || MESSAGES.en;
}

export const MSG = getMessages(LANG_CODE);
