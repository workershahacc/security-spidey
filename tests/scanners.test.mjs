import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isLocalHost, parseSemgrep, parseTrivy, parseZap, zapPlan } from '../skills/security-spidey/scripts/lib/scanners.mjs';
import { checkSite, headerFindings } from '../skills/security-spidey/scripts/lib/web.mjs';

test('Trivy results become findings, and a matched secret is never copied', () => {
  const findings = parseTrivy({
    Results: [
      { Target: 'package-lock.json', Vulnerabilities: [{ Severity: 'HIGH', PkgName: 'left-pad', InstalledVersion: '1.0.0', FixedVersion: '1.0.1', VulnerabilityID: 'CVE-0000-0000' }] },
      { Target: '.env', Secrets: [{ Severity: 'CRITICAL', Title: 'API key', RuleID: 'api-key', StartLine: 3, Match: 'KEY=do-not-copy-me' }] },
    ],
  });
  assert.deepEqual(findings.map((f) => [f.severity, f.where]), [['high', 'package-lock.json'], ['critical', '.env:3']]);
  assert.ok(!JSON.stringify(findings).includes('do-not-copy-me'));
});

test('Semgrep results become findings without copying source lines', () => {
  const [finding] = parseSemgrep({ results: [{ check_id: 'javascript.lang.security.xss', path: 'src\\a.js', start: { line: 7 }, extra: { severity: 'ERROR', message: 'Unsafe', lines: 'const secret = "x"' } }] });
  assert.deepEqual([finding.severity, finding.where, finding.sheet], ['high', 'src/a.js:7', 'xss']);
  assert.ok(!JSON.stringify(finding).includes('const secret'));
});

test('ZAP alerts become findings in plain text', () => {
  const [finding] = parseZap({ site: [{ '@name': 'https://a.example', alerts: [{ name: 'CSP Header Not Set', riskcode: '2', desc: '<p>No <b>CSP</b></p>', solution: '<p>Add one</p>', instances: [{ uri: 'https://a.example/' }] }] }] });
  assert.deepEqual([finding.severity, finding.detail, finding.fix, finding.sheet], ['medium', 'No CSP', 'Add one', 'csp']);
});

const jobs = (plan) => Object.fromEntries(JSON.parse(plan).jobs.map((j) => [j.type, j.parameters]));

test('a ZAP scan of a remote site never submits a form and never attacks', () => {
  const plan = jobs(zapPlan('https://a.example', '/tmp/x'));
  assert.equal(plan.spider.postForm, false);
  assert.equal(plan.spider.processForm, false);
  assert.ok(!('activeScan' in plan));
});

test('an active scan is refused anywhere but a local address', () => {
  assert.throws(() => zapPlan('https://a.example', '/tmp/x', { active: true }), /local address/);
  assert.throws(() => zapPlan('https://localhost.a.example', '/tmp/x', { active: true }), /local address/);
  assert.ok('activeScan' in jobs(zapPlan('http://localhost:3000', '/tmp/x', { active: true })));
  for (const url of ['http://127.0.0.1', 'http://[::1]:8080', 'http://app.test']) assert.ok(isLocalHost(url), url);
});

test('missing headers are reported and a complete set is quiet', () => {
  const none = headerFindings(new Headers(), 'https://a.example').map((f) => f.title);
  for (const title of ['No Content-Security-Policy', 'No Strict-Transport-Security', 'No X-Content-Type-Options: nosniff', 'Page can be framed by other sites']) assert.ok(none.includes(title), title);
  const full = new Headers({
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=31536000',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'origin-agent-cluster': '?1',
    'x-dns-prefetch-control': 'off',
    'x-download-options': 'noopen',
    'x-permitted-cross-domain-policies': 'none',
    'x-xss-protection': '0',
  });
  assert.deepEqual(headerFindings(full, 'https://a.example'), []);
});

test('the live check only ever sends GET', async () => {
  const methods = [];
  await checkSite('https://a.example', { delayMs: 0, fetchImpl: async (url, init) => {
    methods.push(init.method);
    return url.startsWith('http:') ? new Response(null, { status: 301, headers: { location: 'https://a.example/' } }) : new Response('<form method="post"></form>');
  } });
  assert.deepEqual(methods, ['GET', 'GET', 'GET']);
});

// Found by the Juice Shop run: its packaged build has no lock file, so Trivy checked no dependency
// and the report still said it ran.
test('a package.json with dependencies and no lock file is named, since Trivy reads lock files only', async () => {
  const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = await import('node:fs');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const root = mkdtempSync(join(tmpdir(), 'spidey-lock-'));
  try {
    const put = (name, text) => { mkdirSync(join(root, name, '..'), { recursive: true }); writeFileSync(join(root, name), text); };
    put('package.json', '{"dependencies":{"express":"5.1.0"}}');
    put('tools/package.json', '{"name":"no-deps"}');
    put('web/package.json', '{"devDependencies":{"vite":"7.0.0"}}');
    put('web/pnpm-lock.yaml', 'lockfileVersion: 9.0\n');
    put('workspace/package.json', '{"dependencies":{"zod":"4.0.0"}}');
    put('workspace/packages/a/package.json', '{"dependencies":{"zod":"4.0.0"}}');
    put('workspace/package-lock.json', '{}');
    const { unlockedManifests } = await import('../skills/security-spidey/scripts/lib/scanners.mjs');
    assert.deepEqual(unlockedManifests(root), ['package.json']);
    put('package-lock.json', '{}');
    assert.deepEqual(unlockedManifests(root), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
