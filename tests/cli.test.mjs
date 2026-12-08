import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const path = (p) => fileURLToPath(new URL(p, import.meta.url));
const cli = path('../skills/security-spidey/scripts/spidey.mjs');

function run(fixture) {
  const out = mkdtempSync(join(tmpdir(), 'spidey-test-'));
  const result = spawnSync(process.execPath, [cli, path(`./fixtures/${fixture}`), '--no-trivy', '--no-semgrep', '--no-betterleaks', '--no-zizmor', '--out', out], { encoding: 'utf8' });
  const read = (name) => readFileSync(join(out, name), 'utf8');
  const files = { report: read('report.md'), ignore: read('.gitignore') };
  rmSync(out, { recursive: true, force: true });
  return { status: result.status, ...files };
}

test('high findings exit 1, and the report keeps itself out of git', () => {
  const { status, report, ignore } = run('leaky');
  assert.equal(status, 1);
  assert.equal(ignore, '*\n');
  assert.match(report, /\[high\] Bot check runs only on some requests/);
});

test('checks that did not run are announced and are never an all-clear', () => {
  const { status, report } = run('guarded');
  assert.equal(status, 2);
  assert.match(report, /\*\*Incomplete\.\*\*/);
  assert.match(report, /trivy on guarded: skipped/);
  assert.match(report, /None from the checks that ran\./);
});
