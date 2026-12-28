import fs from 'node:fs';
import { resolveRoute } from '../src/route.mjs';

// Fast-exit recursion guard before reading stdin or loading heavy modules.
if (process.env.AGY_REVIEW_CHILD === '1') {
  process.stdout.write('{"decision":"deny","reason":"Reviewer cannot use tools"}');
  process.exit(0);
}

const ask = reason => ({ decision: 'force_ask', reason });

async function handleEvent(event) {
  // Lightweight routing check: Turbo / Request Review exits here without loading policy/http/client.
  const route = resolveRoute(event);
  if (route.mode !== 'auto') {
    return {};
  }

  const t0 = Date.now();
  const convId = event?.rootConversationId || event?.conversationId || '';
  const toolName = String(event?.toolCall?.name || '');

  const [{ evaluatePolicy, extractUserIntent }, { appendAudit }, { MSG }] = await Promise.all([
    import('../src/policy.mjs'),
    import('../src/audit.mjs'),
    import('../src/i18n.mjs')
  ]);

  const policy = evaluatePolicy(event);

  if (policy.action === 'pass') {
    if (process.env.GUARDIAN_LOG_PASS === '1') {
      appendAudit({
        convId,
        route: route.source,
        stage: policy.stage,
        tool: toolName,
        target: policy.target,
        decision: 'pass',
        ms: Date.now() - t0
      });
    }
    return {};
  }

  if (policy.action === 'fast_approve') {
    appendAudit({
      convId,
      route: route.source,
      stage: policy.stage,
      tool: toolName,
      target: policy.target,
      decision: 'auto_approve',
      risk: 'low',
      reason: policy.reason,
      ms: Date.now() - t0
    });
    return { decision: 'auto_approve', reason: policy.reason };
  }

  if (policy.action === 'ask') {
    appendAudit({
      convId,
      route: route.source,
      stage: policy.stage,
      tool: toolName,
      target: policy.target,
      decision: 'force_ask',
      risk: 'high',
      reason: policy.reason,
      ms: Date.now() - t0
    });
    return ask(policy.reason);
  }

  if (policy.action === 'deny') {
    appendAudit({
      convId,
      route: route.source,
      stage: policy.stage,
      tool: toolName,
      target: policy.target,
      decision: 'deny',
      risk: 'critical',
      reason: policy.reason,
      ms: Date.now() - t0
    });
    return { decision: 'deny', reason: policy.reason };
  }

  // Layer 3: Codex-style Guardian review via persistent daemon (lazy-loaded only when needed)
  const intent = extractUserIntent(event?.transcriptPath, event?.lastUserInput);
  if (!intent.currentUserRequest && intent.recentUserRequests.length === 0) {
    const reason = MSG.missingIntentAsk;
    appendAudit({
      convId,
      route: route.source,
      stage: 'missing-intent',
      tool: toolName,
      target: policy.target,
      decision: 'force_ask',
      risk: 'high',
      reason,
      ms: Date.now() - t0
    });
    return ask(reason);
  }

  const [{ requestGuardianReview }, { MODEL_SLUG }] = await Promise.all([
    import('../src/client.mjs'),
    import('../src/config.mjs')
  ]);

  const reviewPayload = {
    category: policy.category,
    userIntent: intent,
    action: policy.summaryObj,
    cacheKey: policy.cacheKey ? `${convId}|${policy.cacheKey}` : undefined
  };

  try {
    const verdict = await requestGuardianReview(reviewPayload);
    const totalMs = Date.now() - t0;

    let hookOut;
    if (verdict.outcome === 'allow') {
      hookOut = {
        decision: 'auto_approve',
        reason: MSG.guardianAllow(verdict.risk, verdict.reason)
      };
    } else if (verdict.outcome === 'deny') {
      hookOut = {
        decision: 'deny',
        reason: MSG.guardianDeny(verdict.risk, verdict.reason)
      };
    } else {
      hookOut = ask(MSG.guardianAsk(verdict.risk, verdict.reason));
    }

    appendAudit({
      convId,
      route: route.source,
      stage: verdict.cached ? 'guardian-cache' : 'guardian',
      model: MODEL_SLUG,
      tool: toolName,
      category: policy.category,
      target: policy.target,
      outcome: verdict.outcome,
      decision: hookOut.decision,
      risk: verdict.risk,
      reason: verdict.reason,
      ms: totalMs,
      inputTokens: verdict.usage?.input_tokens || 0,
      cacheReadTokens: verdict.usage?.cache_read_tokens || 0
    });

    return hookOut;
  } catch (err) {
    const errMsg = String(err?.message || err);
    const reason = MSG.guardianFallback(errMsg.slice(0, 110));
    appendAudit({
      convId,
      route: route.source,
      stage: 'fallback-error',
      model: MODEL_SLUG,
      tool: toolName,
      target: policy.target,
      decision: 'force_ask',
      risk: 'high',
      reason: errMsg,
      ms: Date.now() - t0
    });
    return ask(reason);
  }
}

let output;
try {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  output = await handleEvent(input);
} catch (err) {
  let msg = 'Guardian hook error; escalated to human confirmation.';
  try {
    const [{ appendAudit }, { MSG }] = await Promise.all([
      import('../src/audit.mjs'),
      import('../src/i18n.mjs')
    ]);
    msg = MSG.fatalParseAsk;
    appendAudit({
      stage: 'fatal-parse',
      decision: 'force_ask',
      reason: String(err?.message || err)
    });
  } catch {}
  output = ask(msg);
}
process.stdout.write(JSON.stringify(output));
process.exit(0);
