import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

test('--active with a public address is refused before any request is sent', () => {
  // A fetch that throws if called: the run must stop before the first request.
  const guard = join(mkdtempSync(join(tmpdir(), 'spidey-guard-')), 'no-network.mjs');
  writeFileSync(guard, "globalThis.fetch = () => { throw new Error('a request was sent'); };\n");
  const result = spawnSync(process.execPath, ['--import', pathToFileURL(guard).href, cli, 'https://example.com', 'http://localhost:3000', '--active', '--no-zap'], { encoding: 'utf8' });
  assert.equal(result.status, 64, result.stdout + result.stderr);
  assert.match(result.stderr, /--active attacks the target.*local address.*https:\/\/example\.com/s);
  assert.doesNotMatch(result.stdout, /Site https:\/\/example\.com/);
});
