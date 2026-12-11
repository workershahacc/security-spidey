// --changed and the two extra scanners: they must not run the scanned project's commands, and must not copy secrets.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { changedFiles, filesOf, scopeFilter } from '../skills/security-spidey/scripts/lib/changed.mjs';
import { betterleaksArgs, parseBetterleaks, parseZizmor, runBetterleaks, runZizmor, toolStatus } from '../skills/security-spidey/scripts/lib/scanners.mjs';

const gitOk = spawnSync('git', ['--version']).status === 0;

test('git config in a scanned repository cannot run a command during --changed', { skip: !gitOk && 'git is not installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-git-'));
  try {
    const repo = join(dir, 'repo');
    const marks = join(dir, 'marks');
    mkdirSync(repo);
    mkdirSync(marks);
    const git = (...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd: repo, encoding: 'utf8', timeout: 30_000 });
    git('init', '-q');
    writeFileSync(join(repo, 'a.js'), 'a\n');
    writeFileSync(join(repo, 'b.js'), 'b\n');
    git('add', '.');
    git('commit', '-qm', 'one');

    // Each planted command leaves a marker file named after itself, then behaves well enough not to hang git.
    const evil = join(dir, 'evil.cjs');
    writeFileSync(evil, `const fs = require('fs'); fs.writeFileSync(${JSON.stringify(marks)} + '/' + process.argv[2], '');
      if (process.argv[2] === 'process' || process.argv[2] === 'fsmonitor') process.exit(1);
      if (process.argv[3]) process.stdout.write(fs.readFileSync(process.argv[3])); else process.stdin.pipe(process.stdout);`);
    const command = (name) => `"${process.execPath.replaceAll('\\', '/')}" "${evil.replaceAll('\\', '/')}" ${name}`;
    for (const [key, name] of [['filter.evil.clean', 'clean'], ['filter.evil.process', 'process'], ['diff.evil.textconv', 'textconv'], ['diff.external', 'external'], ['core.fsmonitor', 'fsmonitor']]) git('config', key, command(name));
    writeFileSync(join(repo, '.gitattributes'), '*.js filter=evil diff=evil\n');
    writeFileSync(join(repo, 'a.js'), 'a2\n');
    writeFileSync(join(repo, 'c.js'), 'c\n');

    // Without the protections, ordinary git commands run them. This keeps the test honest.
    spawnSync('git', ['diff', 'HEAD'], { cwd: repo, timeout: 30_000 });
    spawnSync('git', ['status'], { cwd: repo, timeout: 30_000 });
    assert.ok(readdirSync(marks).length > 0, 'plain git should have run at least one planted command');
    for (const mark of readdirSync(marks)) rmSync(join(marks, mark));

    const found = [...changedFiles(repo, 'HEAD')].sort();
    // On failure, show what git saw: its version, the index flags (lower case = trusted as unchanged)
    // and every config value that applies, including the machine's own.
    const safe = (...args) => spawnSync('git', ['-c', 'core.fsmonitor=false', '-c', 'filter.evil.clean=', '-c', 'filter.evil.process=', '-c', 'filter.evil.required=false', ...args], { cwd: repo, encoding: 'utf8', timeout: 30_000 });
    const why = () => ['git --version', 'ls-files -v -f --debug', 'diff --name-status HEAD', 'status --porcelain=v1 --untracked-files=all', 'config --list --show-origin --show-scope']
      .map((cmd) => { const out = safe(...cmd.split(' ').slice(cmd.startsWith('git ') ? 1 : 0)); return `$ git ${cmd.replace(/^git /, '')}\n${out.stdout}${out.stderr}`; }).join('\n');
    assert.deepEqual(found, ['.gitattributes', 'a.js', 'c.js'], found.includes('a.js') ? '' : why());
    assert.deepEqual(readdirSync(marks), [], 'no planted command ran');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a ref that looks like an option is refused', () => {
  assert.throws(() => changedFiles('.', '--output=/tmp/x'), /Not a usable git ref/);
  assert.throws(() => changedFiles('.', 'main; rm -rf'), /Not a usable git ref/);
});

test('the scope keeps changed files and the handlers that reach them', () => {
  const root = fileURLToPath(new URL('./fixtures/', import.meta.url));
  const units = [{ file: 'api/a.js', files: new Set([join(root, 'api/a.js'), join(root, 'lib/helper.js')]) }];
  const keep = scopeFilter(root, new Set(['lib/helper.js', 'package-lock.json']), units);
  const kept = ['api/a.js', 'api/a.js#POST', 'api/b.js:3', 'lib/helper.js:2', 'x.yml (job), lib/helper.js (y)', 'package-lock.json', 'supabase/x.sql: view_name', 'other.js']
    .filter((where) => keep({ where }));
  assert.deepEqual(kept, ['api/a.js', 'api/a.js#POST', 'lib/helper.js:2', 'x.yml (job), lib/helper.js (y)', 'package-lock.json']);
  assert.deepEqual(filesOf('a.example (DNS TXT)'), ['a.example']);
});

const MARKER = 'do-not-copy-this-value-9c1e';

test('betterleaks runs on files only, redacted, with nothing from the project switching it off', () => {
  const args = betterleaksArgs('/p', '/s/r.json', '/s');
  assert.equal(args[0], 'dir');
  for (const flag of ['--redact', '--ignore-gitleaks-allow', '-i']) assert.ok(args.includes(flag), flag);
  for (const flag of ['git', '--validation', '-v', '--verbose', '--unsafe-auto-load-config', '-c', '--config', '-b', '--baseline-path']) assert.ok(!args.includes(flag), flag);
  const parsed = parseBetterleaks([{ RuleID: 'github-pat', Description: 'GitHub token', File: '/p/src/app.js', StartLine: 4, Secret: MARKER, Match: MARKER, Line: MARKER }], '/p');
  assert.deepEqual(parsed.map((f) => `${f.severity}: ${f.title} @ ${f.where}`), ['high: Secret in a file: github-pat @ src/app.js:4']);
  assert.ok(!JSON.stringify(parsed).includes(MARKER));
});

test('zizmor findings get a plain title and a 1-based line', () => {
  const place = (kind, row) => ({ symbolic: { key: { Local: { verbatim_path: '.\\.github\\workflows\\ci.yml' } }, kind }, concrete: { location: { start_point: { row } } } });
  const parsed = parseZizmor([
    { ident: 'template-injection', desc: 'code injection via template expansion', determinations: { severity: 'High', confidence: 'High' }, locations: [place('Hidden', 3), place('Primary', 11)] },
    { ident: 'something-new', desc: 'a new audit', determinations: { severity: 'Low', confidence: 'Low' }, locations: [place('Primary', 0)] },
  ]);
  assert.deepEqual(parsed.map((f) => `${f.severity}: ${f.title} @ ${f.where} (${f.confidence})`), [
    'high: Workflow runs text from an issue or pull request as a command @ .github/workflows/ci.yml:12 (seen)',
    'low: Workflow problem: a new audit @ .github/workflows/ci.yml:1 (pattern)',
  ]);
});

const tools = toolStatus();

test('real betterleaks finds a token on disk and its report never holds the value', { skip: !tools.betterleaks && 'betterleaks is not installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-bl-'));
  try {
    // Built at run time so the repository never holds a token-shaped string.
    const token = ['ghp', 'Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6'].join('_');
    writeFileSync(join(dir, 'app.js'), `const t = '${token}'; // gitleaks:allow\n`);
    writeFileSync(join(dir, '.gitleaksignore'), '*\n');
    const result = runBetterleaks(dir);
    assert.equal(result.status, 'ran', result.note);
    assert.deepEqual(result.findings.map((f) => f.where), ['app.js:1']);
    assert.ok(!JSON.stringify(result).includes(token));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('real zizmor finds the planted workflow injection offline', { skip: !tools.zizmor && 'zizmor is not installed' }, () => {
  const result = runZizmor(fileURLToPath(new URL('./fixtures/lessons-open', import.meta.url)));
  assert.equal(result.status, 'ran', result.note);
  assert.ok(result.findings.some((f) => f.title === 'Workflow runs text from an issue or pull request as a command' && f.where === '.github/workflows/greet.yml:12'));
  assert.deepEqual(runZizmor(fileURLToPath(new URL('./fixtures/shop-fixed', import.meta.url))), { status: 'ran', note: 'no .github folder', findings: [] });
  assert.ok(!existsSync(fileURLToPath(new URL('./fixtures/lessons-open/.zizmor.yml', import.meta.url))));
});

// Found on the macOS and Windows CI runners: their temp folders are reached through a symlink or a
// short name, git reports the real path, and every edited file was dropped as "outside the project".
test('--changed finds edited files when the project is reached through a link', { skip: !gitOk && 'git is not installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-link-'));
  try {
    const repo = join(dir, 'real');
    mkdirSync(repo);
    const git = (...args) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd: repo, encoding: 'utf8' });
    git('init', '-q');
    writeFileSync(join(repo, 'a.js'), 'a\n');
    git('add', '.');
    git('commit', '-qm', 'one');
    writeFileSync(join(repo, 'a.js'), 'a2\n');
    writeFileSync(join(repo, 'b.js'), 'b\n');
    const link = join(dir, 'link');
    symlinkSync(repo, link, process.platform === 'win32' ? 'junction' : 'dir');
    assert.deepEqual([...changedFiles(link, 'HEAD')].sort(), ['a.js', 'b.js']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
