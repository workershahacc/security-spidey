import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { detectKinds, indexProject } from '../skills/security-spidey/scripts/lib/project.mjs';
import { renderMarkdown } from '../skills/security-spidey/scripts/lib/report.mjs';

const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const kindsOf = (name, options) => detectKinds(indexProject(fixture(name)), options).map((k) => k.kind);

test('the kind of project is read from its code, and --kind replaces the guess', () => {
  assert.deepEqual(kindsOf('hosted-db'), ['hosted-db']);
  assert.ok(kindsOf('express-app').includes('api'));
  assert.deepEqual(kindsOf('hosted-db', { chosen: ['shop', 'community'] }), ['shop', 'community']);
  assert.throws(() => kindsOf('hosted-db', { chosen: ['casino'] }), /Unknown kind: casino/);
});

test('an unknown --kind stops the run before anything is scanned', () => {
  const cli = fileURLToPath(new URL('../skills/security-spidey/scripts/spidey.mjs', import.meta.url));
  const out = spawnSync(process.execPath, [cli, fixture('guarded'), '--kind', 'casino', '--no-trivy', '--no-semgrep', '--no-betterleaks', '--no-zizmor'], { encoding: 'utf8' });
  assert.equal(out.status, 64);
  assert.match(out.stderr, /Unknown kind/);
});

const base = { when: 'now', endpoints: [], kinds: [], manual: [] };
const finding = (severity, title, confidence, extra = {}) => ({ tool: 'bot-gate', severity, title, where: `${title}.js`, detail: `${title} could happen.`, fix: 'Fix it.', sheet: 'bots', confidence, ...extra });

test('the report leads with the three worst, certain ones before suspected ones', () => {
  const report = renderMarkdown({
    ...base,
    checks: [{ name: 'bot-gate audit', target: 'p', status: 'ran' }],
    findings: [finding('medium', 'm', 'pattern'), finding('high', 'suspected', 'pattern'), finding('high', 'seen', 'seen'), finding('critical', 'c', 'pattern'), finding('low', 'l', 'seen')],
  });
  const worst = report.split('## Worst first')[1].split('##')[0];
  assert.deepEqual([...worst.matchAll(/\*\*(\w+)\*\*/g)].map((m) => m[1]), ['c', 'seen', 'suspected']);
  assert.match(report, /\*\*What could happen:\*\* c could happen\./);
  assert.match(report, /\*\*How sure:\*\* Pattern match in the code/);
  assert.match(report, /\*\*Confirm the fix:\*\*/);
});

test('findings never say which scanner found them, and gaps and owner-only checks are listed as not checked', () => {
  const report = renderMarkdown({
    ...base,
    manual: ['Check the payment dashboard.'],
    checks: [{ name: 'trivy', target: 'p', status: 'missing', note: 'Trivy is not installed' }],
    findings: [{ tool: 'semgrep', severity: 'high', title: 'Code pattern: x', where: 'a.js:1', detail: 'd', fix: '', sheet: 'xss', confidence: 'pattern' }],
  });
  const findingsPart = report.split('## Findings')[1].split('## Not checked')[0];
  assert.ok(!/semgrep|trivy|Found by/i.test(findingsPart));
  const notChecked = report.split('## Not checked')[1];
  assert.match(notChecked, /trivy on p: missing/);
  assert.match(notChecked, /Check the payment dashboard\./);
});

test('a clean run never claims the site is safe', () => {
  const report = renderMarkdown({ ...base, checks: [{ name: 'bot-gate audit', target: 'p', status: 'ran' }], findings: [] });
  assert.match(report, /not a promise/);
  assert.match(report, /## Not checked/);
});
