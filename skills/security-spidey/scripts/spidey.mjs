#!/usr/bin/env node
// security-spidey: one command over the bot-gate audit, Trivy, Semgrep, header checks and ZAP.
import { existsSync, statSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { changedFiles, scopeFilter } from './lib/changed.mjs';
import { auditCode } from './lib/code.mjs';
import { auditGates } from './lib/gates.mjs';
import { detectKinds, indexProject, KINDS, platformChecklist } from './lib/project.mjs';
import { countBySeverity, writeReport } from './lib/report.mjs';
import { isLocalHost, runBetterleaks, runSemgrep, runTrivy, runZap, unlockedManifests, runZizmor, toolStatus } from './lib/scanners.mjs';
import { BY_HAND, installTool, PINNED, TOOLS_DIR, uninstallTools } from './lib/tools.mjs';
import { checkDns, checkSite, PLATFORM_HOST } from './lib/web.mjs';

const USAGE = `Usage: node spidey.mjs [project folder ...] [https://site-you-own ...] [options]

With no target, the current folder is scanned. Only scan code and sites you own.

  --no-trivy     skip dependency, secret and misconfiguration scan
  --no-semgrep   skip code pattern scan
  --no-betterleaks  skip the second secret scan
  --no-zizmor    skip the GitHub Actions workflow scan
  --no-zap       skip the ZAP scan of live sites
  --active       ZAP active scan; local addresses only (localhost, 127.0.0.1, *.test)
  --probe        also ask a live site for files nothing links to (.env, .git, backups)
                 and send a made-up Origin; only for a site that is yours
  --changed <ref>  report only findings in files changed since <ref> (for pull requests)
  --kind <list>  what the project is, when the guess is wrong: ${Object.keys(KINDS).join(', ')}
  --out <dir>    where to write the report (default: <first project>/.security-spidey)
  doctor         show which tools are installed
  install <tool> download a pinned, checksum-verified copy: ${Object.keys(PINNED).join(', ')}
  uninstall      remove the copies install downloaded

Exit code: 1 critical or high findings, 2 a check did not run, 64 the command was refused (a wrong option or target), 0 otherwise.`;

let parsed;
try {
  parsed = parseArgs({
    allowPositionals: true,
    options: {
      'no-trivy': { type: 'boolean' },
      'no-semgrep': { type: 'boolean' },
      'no-zap': { type: 'boolean' },
      'no-betterleaks': { type: 'boolean' },
      'no-zizmor': { type: 'boolean' },
      changed: { type: 'string' },
      active: { type: 'boolean' },
      probe: { type: 'boolean' },
      kind: { type: 'string' },
      out: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
} catch (err) {
  console.error(`${err.message}

${USAGE}`);
  process.exit(64);
}
const { values, positionals } = parsed;

if (values.help) {
  console.log(USAGE);
  process.exit(0);
}
if (positionals[0] === 'doctor') {
  const tools = toolStatus();
  for (const [name, path] of Object.entries(tools)) console.log(`${path ? 'ok     ' : 'MISSING'} ${name}${path ? `  ${path}` : ''}`);
  process.exit(Object.values(tools).every(Boolean) ? 0 : 2);
}

if (positionals[0] === 'install') {
  const wanted = positionals.slice(1);
  const unknown = wanted.filter((t) => !PINNED[t]);
  if (!wanted.length || unknown.length) {
    console.error(`${unknown.length ? `Not something install can fetch: ${unknown.join(', ')}
` : ''}Choose from: ${Object.keys(PINNED).join(', ')}`);
    for (const [name, how] of Object.entries(BY_HAND)) console.error(`  ${name}: ${how}`);
    process.exit(64);
  }
  try {
    for (const tool of wanted) await installTool(tool);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  process.exit(0);
}
if (positionals[0] === 'uninstall') {
  uninstallTools();
  console.log(`Removed ${TOOLS_DIR} (tools you installed yourself are untouched).`);
  process.exit(0);
}

const urls = positionals.filter((p) => /^https?:\/\//i.test(p));
const folders = positionals.filter((p) => !/^https?:\/\//i.test(p)).map((p) => resolve(p));
if (!urls.length && !folders.length) folders.push(process.cwd());
// Refuse the whole run before any request, not only the ZAP step: --active is for local addresses.
const publicTargets = values.active ? urls.filter((u) => !isLocalHost(u)) : [];
if (publicTargets.length) {
  console.error(`--active attacks the target, so it is only allowed against a local address (localhost, 127.0.0.1, *.test). Not local: ${publicTargets.join(', ')}\n\n${USAGE}`);
  process.exit(64);
}
for (const folder of folders) {
  if (!existsSync(folder) || !statSync(folder).isDirectory()) {
    console.error(`Not a folder: ${folder}\n\n${USAGE}`);
    process.exit(64);
  }
}

const checks = [];
const findings = [];
const endpoints = [];
const kinds = [];
const manual = new Set();
const chosenKinds = values.kind?.split(',').map((k) => k.trim()).filter(Boolean);
// With several projects, say which one each line belongs to.
const label = (folder) => (folders.length > 1 ? basename(folder) : '');

// --changed: per project, which findings to show. Hidden ones are counted, never silently dropped.
const scopes = new Map();
let hidden = 0;
let changedCount = 0;

function record(name, target, result) {
  checks.push({ name, target: basename(target) || target, status: result.status, note: result.note });
  const project = folders.includes(target) ? label(target) : '';
  const keep = scopes.get(target);
  const shown = keep ? result.findings.filter(keep) : result.findings;
  hidden += result.findings.length - shown.length;
  findings.push(...shown.map((f) => (project ? { ...f, target: project } : f)));
  console.log(`  ${name}: ${result.status}, ${shown.length} finding(s)${keep && shown.length < result.findings.length ? ` (${result.findings.length - shown.length} outside the change)` : ''}${result.note ? ` (${result.note})` : ''}`);
}

for (const folder of folders) {
  console.log(`\nProject ${folder}`);
  const gates = auditGates(folder);
  if (values.changed) {
    try {
      const changed = changedFiles(folder, values.changed);
      changedCount += changed.size;
      scopes.set(folder, scopeFilter(folder, changed, gates.units));
      console.log(`  ${changed.size} file(s) changed since ${values.changed}`);
    } catch (err) {
      console.error(err.message);
      process.exit(64);
    }
  }
  endpoints.push(...gates.endpoints.map((e) => (label(folder) ? { ...e, target: label(folder) } : e)));
  record('bot-gate audit', folder, { status: 'ran', note: `${gates.endpoints.length} endpoint file(s)${gates.platforms.length ? `; ${gates.platforms.join(', ')}` : ''}`, findings: gates.findings });
  const project = indexProject(folder);
  let found;
  try {
    found = detectKinds(project, { endpoints: gates.endpoints.length, chosen: chosenKinds });
  } catch (err) {
    console.error(err.message);
    process.exit(64);
  }
  kinds.push(...found.map((k) => (label(folder) ? { ...k, label: `${label(folder)}: ${k.label}` } : k)));
  for (const k of found) for (const item of KINDS[k.kind].manual) manual.add(item);
  for (const item of platformChecklist(gates.platforms)) manual.add(item);
  console.log(`  looks like: ${found.map((k) => k.kind).join(', ') || 'nothing in particular'}`);
  const code = auditCode(project, gates);
  record('code checks', folder, { status: 'ran', note: `${code.units.length} request handler(s)`, findings: code.findings });
  const trivy = values['no-trivy'] ? { status: 'skipped', note: '--no-trivy', findings: [] } : runTrivy(folder);
  record('trivy', folder, trivy);
  if (trivy.status === 'ran') {
    for (const name of unlockedManifests(folder)) manual.add(`Dependencies in ${label(folder) ? `${label(folder)}/` : ''}${name}: there is no lock file, and Trivy reads lock files only, so they were not checked for known holes. Create one without running the project's install scripts (for npm: npm install --package-lock-only --ignore-scripts), commit it, and run again.`);
  }
  const semgrep = values['no-semgrep'] ? { status: 'skipped', note: '--no-semgrep', findings: [] } : runSemgrep(folder);
  record('semgrep', folder, semgrep);
  if (semgrep.status === 'ran') manual.add("Code the project tells Semgrep to skip (its .semgrepignore file and nosemgrep comments): Semgrep honours them, so look at what they exclude.");
  record('betterleaks', folder, values['no-betterleaks'] ? { status: 'skipped', note: '--no-betterleaks', findings: [] } : runBetterleaks(folder));
  record('zizmor', folder, values['no-zizmor'] ? { status: 'skipped', note: '--no-zizmor', findings: [] } : runZizmor(folder));
}

for (const url of urls) {
  console.log(`\nSite ${url}`);
  try {
    record('site checks', url, { status: 'ran', note: values.probe ? 'with probes' : '', findings: await checkSite(url, { probe: values.probe }) });
  } catch (err) {
    record('site checks', url, { status: 'failed', note: err.message, findings: [] });
  }
  if (!values.probe) manual.add(`Files nothing links to on ${url} (.env, .git, backups), and whether other websites can read it as a signed-in visitor: not probed. Run again with --probe if the site is yours.`);
  try {
    const host = new URL(url).hostname;
    if (isLocalHost(url)) record('email and DNS', url, { status: 'ran', note: 'local address, nothing to look up', findings: [] });
    else if (PLATFORM_HOST.test(host)) {
      record('email and DNS', url, { status: 'ran', note: 'hosting platform address; its DNS belongs to the platform', findings: [] });
      manual.add(`Email records (SPF, DMARC, DKIM) for the domain your email is sent from: ${host} belongs to a hosting platform, so run again with your own domain's address if you have one.`);
    } else record('email and DNS', url, { status: 'ran', note: '', findings: await checkDns(url) });
  } catch (err) {
    record('email and DNS', url, { status: 'failed', note: err.message, findings: [] });
  }
  try {
    record('zap', url, values['no-zap'] ? { status: 'skipped', note: '--no-zap', findings: [] } : runZap(url, { active: values.active }));
  } catch (err) {
    record('zap', url, { status: 'failed', note: err.message, findings: [] });
  }
}

const out = values.out ? resolve(values.out) : join(folders[0] ?? process.cwd(), '.security-spidey');
// Two checks can find the same thing (both secret scanners, a code check and zizmor): show it once.
const seen = new Set();
const unique = findings.filter((f) => {
  const key = `${f.target ?? ''}|${/^Secret in a file/.test(f.title) ? 'secret' : f.title}|${f.where}`;
  if (seen.has(key)) return false;
  seen.add(key);
  return true;
});
const scope = values.changed ? `Only findings in the ${changedCount} file(s) changed since ${values.changed}, and in request handlers that use them, are shown. ${hidden} finding(s) elsewhere in the project were left out. Run without --changed to see everything.` : undefined;
const path = writeReport(out, { when: new Date().toISOString(), checks, findings: unique, endpoints, kinds, manual: [...manual], scope });
const counts = countBySeverity(unique);
console.log(`\n${Object.entries(counts).map(([s, n]) => `${n} ${s}`).join(', ')}`);
console.log(`Report: ${path}`);
process.exitCode = counts.critical + counts.high ? 1 : checks.some((c) => c.status !== 'ran') ? 2 : 0;
