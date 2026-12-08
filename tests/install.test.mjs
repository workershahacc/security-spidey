// The installer, run against a throwaway home folder.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const installer = fileURLToPath(new URL('../install.mjs', import.meta.url));
const skillFile = fileURLToPath(new URL('../skills/security-spidey/SKILL.md', import.meta.url));

function sandbox() {
  const home = mkdtempSync(join(tmpdir(), 'spidey-home-'));
  const env = { ...process.env, CLAUDE_CONFIG_DIR: join(home, '.claude'), HOME: home, USERPROFILE: home, LOCALAPPDATA: join(home, 'local') };
  const run = (args, input = '') => spawnSync(process.execPath, [installer, ...args], { env, input, encoding: 'utf8', timeout: 60_000 });
  return { home, link: join(home, '.claude', 'skills', 'security-spidey'), tools: join(home, 'local', 'security-spidey', 'tools'), run };
}

test('install links the skill, a second run replaces the link, uninstall removes only what it made', () => {
  const box = sandbox();
  try {
    assert.equal(box.run([]).status, 0);
    assert.equal(readFileSync(join(box.link, 'SKILL.md'), 'utf8'), readFileSync(skillFile, 'utf8'));
    assert.equal(box.run([]).status, 0);
    mkdirSync(box.tools, { recursive: true });
    const result = box.run(['--uninstall']);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(!existsSync(box.link) && !existsSync(box.tools));
    assert.ok(existsSync(skillFile), 'the skill itself is never deleted');
  } finally {
    rmSync(box.home, { recursive: true, force: true });
  }
});

test("a real folder already at the skill's place is left alone", () => {
  const box = sandbox();
  try {
    mkdirSync(box.link, { recursive: true });
    writeFileSync(join(box.link, 'mine.txt'), 'keep me');
    assert.equal(box.run([]).status, 1);
    assert.equal(box.run(['--uninstall']).status, 0);
    assert.equal(readFileSync(join(box.link, 'mine.txt'), 'utf8'), 'keep me');
  } finally {
    rmSync(box.home, { recursive: true, force: true });
  }
});

test('--tools says what it would download and downloads nothing without a yes', () => {
  const box = sandbox();
  try {
    const result = box.run(['--tools'], 'n\n');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /trivy v0\.77\.0 {2}https:\/\/github\.com\/aquasecurity\/trivy\/releases\/download\//);
    assert.match(result.stdout, /Nothing downloaded/);
    assert.ok(!existsSync(box.tools));
  } finally {
    rmSync(box.home, { recursive: true, force: true });
  }
});
