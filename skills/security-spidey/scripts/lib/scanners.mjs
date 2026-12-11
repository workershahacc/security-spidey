// Trivy, Semgrep, betterleaks, zizmor and ZAP: find the installed tool, run it, turn its JSON into findings.
// None of their code is bundled here. A tool that is missing or fails is reported, never counted as clean.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, relative } from 'node:path';
import { readText, rel, SKIP_DIRS, walk } from './files.mjs';
import { DATA_DIR, installedPath } from './tools.mjs';

export { DATA_DIR };
const WINDOWS = process.platform === 'win32';
const LOCAL = process.env.LOCALAPPDATA || join(DATA_DIR, '..');

const exe = (name) => (WINDOWS ? `${name}.exe` : name);
const listDir = (dir) => {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
};
const onPath = (name) => (process.env.PATH ?? '').split(delimiter).map((dir) => join(dir, exe(name))).find((p) => existsSync(p));
// The pinned copy from `spidey.mjs install` wins over whatever else is on the machine.
const pinned = (tool) => (existsSync(installedPath(tool)) ? installedPath(tool) : undefined);

function findTrivy() {
  const winget = join(LOCAL, 'Microsoft', 'WinGet', 'Packages');
  const packaged = listDir(winget).filter((d) => d.startsWith('AquaSecurity.Trivy')).map((d) => join(winget, d, 'trivy.exe'));
  return pinned('trivy') ?? onPath('trivy') ?? packaged.find((p) => existsSync(p));
}

function findSemgrep() {
  const own = join(DATA_DIR, 'semgrep', WINDOWS ? 'Scripts' : 'bin', exe('semgrep'));
  return onPath('semgrep') ?? (existsSync(own) ? own : undefined);
}

const javaMajor = (java) => {
  const out = spawnSync(java, ['-version'], { encoding: 'utf8' });
  const version = `${out.stderr}${out.stdout}`.match(/version "(\d+)(?:\.(\d+))?/);
  if (!version) return 0;
  return version[1] === '1' ? Number(version[2]) : Number(version[1]);
};

/** ZAP needs Java 17 or newer, which is often not the first "java" on PATH. */
function findJava() {
  const candidates = [process.env.SPIDEY_JAVA];
  for (const base of ['C:\\Program Files\\Eclipse Adoptium', 'C:\\Program Files\\Java', '/usr/lib/jvm']) {
    candidates.push(...listDir(base).sort().reverse().map((d) => join(base, d, 'bin', exe('java'))));
  }
  if (process.env.JAVA_HOME) candidates.push(join(process.env.JAVA_HOME, 'bin', exe('java')));
  candidates.push(onPath('java'));
  return candidates.find((p) => p && existsSync(p) && javaMajor(p) >= 17);
}

function findZap() {
  const dirs = [process.env.ZAP_HOME, 'C:\\Program Files\\ZAP\\Zed Attack Proxy', '/usr/share/zaproxy', '/opt/zaproxy', '/Applications/ZAP.app/Contents/Java'];
  for (const dir of dirs.filter(Boolean)) {
    const jar = listDir(dir).find((f) => /^zap-[\d.]+\.jar$/.test(f));
    if (jar) return join(dir, jar);
  }
  return undefined;
}

const findPinnedOrPath = (tool) => pinned(tool) ?? onPath(tool);

export function toolStatus() {
  return { trivy: findTrivy(), semgrep: findSemgrep(), betterleaks: findPinnedOrPath('betterleaks'), zizmor: findPinnedOrPath('zizmor'), zap: findZap(), java: findJava() };
}

/** The environment without anything that points a scanner at outside config or hands it a token. */
const cleanEnv = (names) => Object.fromEntries(Object.entries(process.env).filter(([k]) => !names.includes(k.toUpperCase())));

const run = (command, args, options = {}) => spawnSync(command, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 20 * 60_000, ...options });
const tail = (out) => `${out.error?.message ?? ''}\n${out.stderr ?? ''}\n${out.stdout ?? ''}`.trim().split('\n').slice(-4).join(' | ').slice(0, 600);
const readJson = (path) => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
};
function scratch(prefix) {
  const dir = join(tmpdir(), `spidey-${prefix}-${process.pid}-${Date.now()}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

const SEVERITY = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', UNKNOWN: 'info' };

/** Never copies a matched secret into the report: only where it is and which rule matched. */
export function parseTrivy(report) {
  const findings = [];
  for (const result of report.Results ?? []) {
    const where = result.Target;
    for (const v of result.Vulnerabilities ?? []) {
      findings.push({ tool: 'trivy', severity: SEVERITY[v.Severity] ?? 'info', title: `Vulnerable dependency: ${v.PkgName}`, where, detail: `${v.VulnerabilityID} in ${v.InstalledVersion}`, fix: v.FixedVersion ? `Update to ${v.FixedVersion}` : 'No fixed version published yet.', sheet: 'deps', confidence: 'database', verify: 'Update the package, reinstall, and run security-spidey again: the entry should be gone.' });
    }
    for (const s of result.Secrets ?? []) {
      findings.push({ tool: 'trivy', severity: SEVERITY[s.Severity] ?? 'high', title: `Secret in a file: ${s.Title}`, where: `${where}:${s.StartLine}`, detail: s.RuleID, fix: 'Revoke the secret, issue a new one and keep it out of the repository. Deleting the file does not help while the old value still works.', sheet: 'secrets', confidence: 'seen', verify: 'Confirm the old key is refused by its provider, then run security-spidey again.' });
    }
    for (const m of result.Misconfigurations ?? []) {
      findings.push({ tool: 'trivy', severity: SEVERITY[m.Severity] ?? 'info', title: `Misconfiguration: ${m.Title}`, where, detail: m.Message, fix: m.Resolution, sheet: 'docker', confidence: 'seen' });
    }
  }
  return findings;
}

/**
 * No usage data, no update check, and no settings read from the scanned project: Trivy otherwise loads
 * trivy.yaml, .trivyignore and trivy-secret.yaml from where it runs, so a project could hide its own findings.
 */
export function trivyArgs(root, output) {
  const skip = [...SKIP_DIRS].flatMap((d) => ['--skip-dirs', `**/${d}`]);
  return ['fs', '--scanners', 'vuln,secret,misconfig', '--format', 'json', '--output', output, '--quiet', '--disable-telemetry', '--skip-version-check', '--config', '', '--ignorefile', '', '--secret-config', '', ...skip, root];
}

export function runTrivy(root) {
  const trivy = findTrivy();
  if (!trivy) return { status: 'missing', note: 'Trivy is not installed', findings: [] };
  const dir = scratch('trivy');
  const output = join(dir, 'trivy.json');
  const out = run(trivy, trivyArgs(root, output), { cwd: dir });
  const report = readJson(output);
  rmSync(dir, { recursive: true, force: true });
  if (out.status !== 0 || !report) return { status: 'failed', note: tail(out), findings: [] };
  return { status: 'ran', note: '', findings: parseTrivy(report) };
}

const LOCK_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];

/**
 * package.json files with dependencies and no lock file beside them or in a folder above (a workspace).
 * Trivy reads lock files only, so their dependencies go unchecked even when Trivy "ran".
 */
export function unlockedManifests(root) {
  const out = [];
  for (const path of walk(root)) {
    const name = rel(root, path);
    if (!/(?:^|\/)package\.json$/.test(name)) continue;
    let pkg;
    try {
      pkg = JSON.parse(readText(path) ?? '');
    } catch {
      continue;
    }
    if (!Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }).length) continue;
    const parts = name.split('/').slice(0, -1);
    let locked = false;
    for (let i = parts.length; i >= 0 && !locked; i--) locked = LOCK_FILES.some((lock) => existsSync(join(root, ...parts.slice(0, i), lock)));
    if (!locked) out.push(name);
  }
  return out.sort();
}

export function parseSemgrep(report) {
  const severity = { CRITICAL: 'critical', ERROR: 'high', HIGH: 'high', WARNING: 'medium', MEDIUM: 'medium', INFO: 'low', LOW: 'low' };
  return (report.results ?? []).map((r) => ({
    tool: 'semgrep',
    severity: severity[r.extra?.severity] ?? 'info',
    title: `Code pattern: ${String(r.check_id).split('.').pop()}`,
    where: `${String(r.path).replaceAll('\\', '/')}:${r.start?.line ?? 0}`,
    detail: String(r.extra?.message ?? '').slice(0, 300),
    fix: r.extra?.fix ? 'An automatic fix exists for this pattern; review it before applying.' : '',
    confidence: 'pattern',
    sheet: /secret|token|key/i.test(r.check_id) ? 'secrets' : /xss/i.test(r.check_id) ? 'xss' : /csrf/i.test(r.check_id) ? 'csrf' : 'injection',
  }));
}

export function runSemgrep(root) {
  const semgrep = findSemgrep();
  if (!semgrep) return { status: 'missing', note: 'Semgrep is not installed', findings: [] };
  const dir = scratch('semgrep');
  const output = join(dir, 'semgrep.json');
  const exclude = [...SKIP_DIRS].flatMap((d) => ['--exclude', d]);
  // Rules are downloaded from the Semgrep registry; --metrics=off keeps anything about the project here.
  const out = run(semgrep, ['scan', '--config', 'p/default', '--metrics=off', '--disable-version-check', '--json', '--output', output, ...exclude, '.'], {
    cwd: root,
    env: { ...process.env, PYTHONUTF8: '1' },
  });
  const report = readJson(output);
  rmSync(dir, { recursive: true, force: true });
  if (!report || (out.status !== 0 && out.status !== 1)) return { status: 'failed', note: tail(out), findings: [] };
  const scanned = report.paths?.scanned?.length ?? 0;
  const errors = report.errors?.length ?? 0;
  if (!scanned) return { status: 'failed', note: `Semgrep scanned no files${errors ? ` (${errors} errors)` : ''}`, findings: [] };
  return { status: 'ran', note: `${scanned} files${errors ? `, ${errors} could not be fully read` : ''}`, findings: parseSemgrep(report) };
}

export const isLocalHost = (url) => {
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost') || host.endsWith('.test');
};

/**
 * A ZAP Automation Framework plan. On any remote site it is passive: the spider follows links and
 * never submits a form, because a submitted signup form is exactly the junk this tool exists to stop.
 */
export function zapPlan(url, reportDir, { active = false } = {}) {
  if (active && !isLocalHost(url)) throw new Error('An active scan attacks the target. It is only allowed against a local address.');
  const origin = new URL(url).origin;
  const scope = `${origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}.*`;
  const jobs = [
    { type: 'passiveScan-config', parameters: { maxAlertsPerRule: 5, scanOnlyInScope: true } },
    { type: 'spider', parameters: { context: 'target', url, maxDuration: 2, maxDepth: 4, maxChildren: 25, postForm: active, processForm: active } },
    { type: 'passiveScan-wait', parameters: { maxDuration: 5 } },
    ...(active ? [{ type: 'activeScan', parameters: { context: 'target', maxScanDurationInMins: 10 } }] : []),
    { type: 'report', parameters: { template: 'traditional-json', reportDir, reportFile: 'zap.json' } },
  ];
  // JSON is valid YAML, so no YAML library is needed.
  return JSON.stringify(
    {
      env: {
        contexts: [{ name: 'target', urls: [url], includePaths: [scope], excludePaths: ['.*(?i)(logout|signout|sign-out|unsubscribe|delete|remove|cancel).*'] }],
        parameters: { failOnError: true, progressToStdout: false },
      },
      jobs,
    },
    null,
    2,
  );
}

const plainText = (html) => String(html ?? '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

export function parseZap(report) {
  const severity = { 3: 'high', 2: 'medium', 1: 'low', 0: 'info' };
  return (report.site ?? []).flatMap((site) =>
    (site.alerts ?? []).map((a) => ({
      tool: 'zap',
      severity: severity[a.riskcode] ?? 'info',
      title: a.name ?? a.alert,
      where: (a.instances ?? []).slice(0, 3).map((i) => i.uri).join(', ') || site['@name'],
      detail: plainText(a.desc).slice(0, 300),
      fix: plainText(a.solution).slice(0, 300),
      confidence: 'seen',
      sheet: /content security|csp/i.test(a.name) ? 'csp' : /transport|hsts/i.test(a.name) ? 'hsts' : /csrf/i.test(a.name) ? 'csrf' : 'headers',
    })),
  );
}

export function runZap(url, options = {}) {
  const jar = findZap();
  const java = findJava();
  if (!jar || !java) return { status: 'missing', note: !jar ? 'ZAP is not installed' : 'ZAP needs Java 17 or newer', findings: [] };
  const dir = scratch('zap');
  const plan = join(dir, 'plan.yaml');
  writeFileSync(plan, zapPlan(url, dir, options));
  // Its own home folder, so a ZAP you use by hand is left alone. -silent: no update checks or other calls out.
  const out = run(java, ['-Xmx1g', '-jar', jar, '-cmd', '-silent', '-dir', join(DATA_DIR, 'zap-home'), '-autorun', plan], { cwd: dir });
  const report = readJson(join(dir, 'zap.json'));
  rmSync(dir, { recursive: true, force: true });
  if (!report) return { status: 'failed', note: tail(out), findings: [] };
  return { status: 'ran', note: options.active ? 'active scan' : 'passive scan, no forms submitted', findings: parseZap(report) };
}

const SECRET_FIX = 'Revoke the secret, issue a new one and keep it out of the repository. Deleting the file does not help while the old value still works.';

/** Location and rule only. betterleaks runs with --redact, and Secret, Match and Line are never read. */
export function parseBetterleaks(report, root) {
  return (Array.isArray(report) ? report : []).map((f) => ({
    tool: 'betterleaks',
    severity: 'high',
    title: `Secret in a file: ${f.RuleID}`,
    where: `${relative(root, String(f.File)).replaceAll('\\', '/')}:${f.StartLine}`,
    detail: String(f.Description ?? f.RuleID).slice(0, 200),
    fix: SECRET_FIX,
    sheet: 'secrets',
    confidence: 'pattern',
    verify: 'Confirm the old key is refused by its provider, then run security-spidey again.',
  }));
}

/**
 * Files on disk only, not git history: reading history runs git log -p, which runs any textconv
 * filter the project's own .git/config names. No ignore file, allow comment, config or baseline
 * from the project is honoured, and nothing is checked against live APIs.
 */
export function betterleaksArgs(root, output, ignoreDir) {
  return ['dir', '--redact', '--no-banner', '--no-color', '--ignore-gitleaks-allow', '-i', ignoreDir, '-l', 'error', '--max-target-megabytes', '5', '-f', 'json', '-r', output, root];
}

export function runBetterleaks(root) {
  const tool = findPinnedOrPath('betterleaks');
  if (!tool) return { status: 'missing', note: 'betterleaks is not installed', findings: [] };
  const dir = scratch('betterleaks');
  const output = join(dir, 'report.json');
  const out = run(tool, betterleaksArgs(root, output, dir), { cwd: dir, env: cleanEnv(['BETTERLEAKS_CONFIG', 'GITLEAKS_CONFIG', 'BETTERLEAKS_CONFIG_TOML', 'GITLEAKS_CONFIG_TOML']) });
  const report = readJson(output);
  rmSync(dir, { recursive: true, force: true });
  if (!report || (out.status !== 0 && out.status !== 1)) return { status: 'failed', note: tail(out), findings: [] };
  return { status: 'ran', note: '', findings: parseBetterleaks(report, root) };
}

const ZIZMOR = {
  'template-injection': ['Workflow runs text from an issue or pull request as a command', 'Anyone who opens an issue or pull request can run commands in your workflow, with its token and secrets.'],
  'dangerous-triggers': ['Workflow runs with your secrets on events strangers can start', 'A pull request from a fork can reach your secrets and write access.'],
  'excessive-permissions': ['Workflow token has more rights than it needs', 'If any step is tricked or a used action is hijacked, the token can push code or change releases.'],
  artipacked: ['Workflow leaves its GitHub token in the checked-out folder', 'A later step or an uploaded artifact can carry the token out.'],
  'unpinned-uses': ['Workflow uses an action by a tag that can be moved', "Whoever controls that action can change what runs in your workflow, as happened with tj-actions/changed-files."],
  'impostor-commit': ['Workflow pins an action to a commit from someone else\'s fork', 'The commit looks official but is not part of the action.'],
  'ref-confusion': ['Workflow action tag and branch share a name', 'Someone can make the name point at different code.'],
  'known-vulnerable-actions': ['Workflow uses an action with a known hole', 'The hole is public, so attackers know how to use it.'],
  'cache-poisoning': ['Release workflow restores a cache others can fill', 'Poisoned cache content can end up in what you publish.'],
  'github-env': ['Workflow lets outside text set environment variables', 'That can be turned into running commands in the workflow.'],
  'insecure-commands': ['Workflow turns on commands GitHub disabled as unsafe', 'Log output can then change environment variables and paths.'],
  'hardcoded-container-credentials': ['Password written into a workflow', 'Anyone who can read the repository has it.'],
  'secrets-inherit': ['Workflow hands all its secrets to another workflow', 'Every secret is exposed to code that needs only some.'],
  'overprovisioned-secrets': ['Workflow hands every secret to one step', 'One mistake in that step exposes all of them.'],
  'self-hosted-runner': ['Workflow runs on a machine of yours', "On a public repository, strangers' pull requests can run code there."],
  'bot-conditions': ['Workflow trusts a bot name that can be faked', 'A check on the actor name can be passed by someone else.'],
  'unpinned-images': ['Workflow uses a container image that can change', 'Whoever controls the image controls what runs.'],
  'use-trusted-publishing': ['Package published with a long-lived token', 'A leaked token lets anyone publish as you. Trusted publishing needs no token.'],
};

/** zizmor's JSON: rows are 0-based, paths are relative to the folder it was given. */
export function parseZizmor(report) {
  const severity = { High: 'high', Medium: 'medium', Low: 'low', Informational: 'info', Unknown: 'info' };
  return (Array.isArray(report) ? report : []).map((f) => {
    const place = f.locations?.find((l) => l.symbolic?.kind === 'Primary') ?? f.locations?.[0];
    const file = String(place?.symbolic?.key?.Local?.given_path ?? place?.symbolic?.key?.Local?.verbatim_path ?? '?').replaceAll('\\', '/').replace(/^\.\//, '');
    const row = place?.concrete?.location?.start_point?.row;
    const [title, impact] = ZIZMOR[f.ident] ?? [`Workflow problem: ${f.desc}`, f.desc];
    return {
      tool: 'zizmor',
      severity: severity[f.determinations?.severity] ?? 'info',
      title,
      where: row === undefined ? file : `${file}:${row + 1}`,
      impact,
      detail: f.desc,
      fix: `See https://docs.zizmor.sh/audits/#${f.ident}`,
      sheet: 'ci',
      confidence: f.determinations?.confidence === 'High' ? 'seen' : 'pattern',
    };
  });
}

/** Offline only, with no token, and no zizmor config or ignore comments from the project. */
export function runZizmor(root) {
  if (!existsSync(join(root, '.github'))) return { status: 'ran', note: 'no .github folder', findings: [] };
  const tool = findPinnedOrPath('zizmor');
  if (!tool) return { status: 'missing', note: 'zizmor is not installed', findings: [] };
  const out = run(tool, ['--offline', '--no-config', '--no-ignores', '--no-progress', '--format', 'json', '-q', '.'], {
    cwd: root,
    env: cleanEnv(['GH_TOKEN', 'GITHUB_TOKEN', 'ZIZMOR_GITHUB_TOKEN', 'ZIZMOR_CONFIG', 'GH_HOST']),
  });
  let report = null;
  try {
    report = JSON.parse(out.stdout);
  } catch {}
  // 0 is clean, 10 to 14 mean findings by highest severity; anything else is a failure.
  if (!report || !(out.status === 0 || (out.status >= 10 && out.status <= 14))) return { status: 'failed', note: tail(out), findings: [] };
  return { status: 'ran', note: '', findings: parseZizmor(report) };
}
