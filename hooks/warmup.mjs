import fs from 'node:fs';
import { resolveRoute } from '../src/route.mjs';

async function main() {
  if (process.env.AGY_REVIEW_CHILD === '1') return;
  try {
    const input = JSON.parse(fs.readFileSync(0, 'utf8'));
    const route = resolveRoute(input);
    if (route.mode === 'auto') {
      const { ensureDaemon } = await import('../src/client.mjs');
      await ensureDaemon({ waitReady: false, warmup: true });
    }
  } catch {
    // SessionStart warmup must never fail or block startup.
  }
}

await main();
process.stdout.write('{}');
process.exit(0);
