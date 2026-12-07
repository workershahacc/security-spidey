// Runs real ZAP against a local page with a signup form and proves the passive scan never posts it.
// Slow, so only on request: set SPIDEY_E2E=1.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runZap, toolStatus } from '../skills/security-spidey/scripts/lib/scanners.mjs';

const { zap, java } = toolStatus();
const skip = !process.env.SPIDEY_E2E ? 'set SPIDEY_E2E=1' : !zap || !java ? 'ZAP or Java 17+ missing' : false;

test('a passive ZAP scan follows links and submits no form', { skip, timeout: 10 * 60_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-zap-'));
  const log = join(dir, 'requests.log');
  const server = spawn(process.execPath, [fileURLToPath(new URL('./fixtures/form-server.mjs', import.meta.url)), log], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const [port] = await once(server.stdout, 'data');
    const result = runZap(`http://127.0.0.1:${String(port).trim()}/`);
    assert.equal(result.status, 'ran', result.note);
    const requests = readFileSync(log, 'utf8').trim().split('\n');
    assert.ok(requests.includes('GET /about'), 'the spider did crawl');
    assert.deepEqual(requests.filter((r) => !r.startsWith('GET ')), []);
    assert.deepEqual(requests.filter((r) => /^GET \/(signup|search)/.test(r)), [], 'no form was submitted');
  } finally {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
