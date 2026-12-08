import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { trivyArgs } from '../skills/security-spidey/scripts/lib/scanners.mjs';
import { assetFor, installedPath, installTool, PINNED } from '../skills/security-spidey/scripts/lib/tools.mjs';

test('Trivy sends no usage data, checks no updates and reads no settings from the scanned project', () => {
  const args = trivyArgs('/project', '/tmp/out.json');
  for (const flag of ['--disable-telemetry', '--skip-version-check']) assert.ok(args.includes(flag), flag);
  for (const flag of ['--config', '--ignorefile', '--secret-config']) assert.equal(args[args.indexOf(flag) + 1], '', `${flag} is empty`);
});

test('every pinned tool is an exact release with a SHA-256 for each supported system', () => {
  for (const [tool, pin] of Object.entries(PINNED)) {
    assert.match(pin.tag, /^v\d+\.\d+\.\d+$/, tool);
    for (const key of ['win32-x64', 'darwin-x64', 'darwin-arm64', 'linux-x64', 'linux-arm64']) {
      const { url, sha256 } = assetFor(tool, ...key.split('-'));
      assert.ok(url.startsWith(`https://github.com/${pin.repo}/releases/download/${pin.tag}/`), url);
      assert.match(sha256, /^[0-9a-f]{64}$/);
    }
  }
  assert.notEqual(PINNED.trivy.tag, 'v0.69.4', 'the compromised Trivy release');
});

test('a download whose hash does not match is refused and nothing is installed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-tools-'));
  try {
    const fake = async () => new Response('not the real file');
    await assert.rejects(installTool('zizmor', { fetchImpl: fake, log: () => {}, dir }), /Refused .* SHA-256/);
    assert.ok(!existsSync(installedPath('zizmor', dir)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
