#!/usr/bin/env node
// security-spidey: one command over the bot-gate audit, Trivy, Semgrep, header checks and ZAP.
import { existsSync, statSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { auditCode } from './lib/code.mjs';
import { auditGates } from './lib/gates.mjs';
import { detectKinds, indexProject, KINDS, platformChecklist } from './lib/project.mjs';
import { countBySeverity, writeReport } from './lib/report.mjs';
import { isLocalHost, runSemgrep, runTrivy, runZap, toolStatus } from './lib/scanners.mjs';
import { checkDns, checkSite } from './lib/web.mjs';

const USAGE = `Usage: node spidey.mjs [project folder ...] [https://site-you-own ...] [options]

With no target, the current folder is scanned. Only scan code and sites you own.

  --no-trivy     skip dependency, secret and misconfiguration scan
  --no-semgrep   skip code pattern scan
  --no-zap       skip the ZAP scan of live sites
  --active       ZAP active scan; local addresses only (localhost, 127.0.0.1, *.test)
  --probe        also ask a live site for files nothing links to (.env, .git, backups)
                 and send a made-up Origin; only for a site that is yours
  --kind <list>  what the project is, when the guess is wrong: ${Object.keys(KINDS).join(', ')}
  --out <dir>    where to write the report (default: <first project>/.security-spidey)
  doctor         show which tools are installed

Exit code: 1 critical or high findings, 2 a check did not run, 0 otherwise.`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    'no-trivy': { type: 'boolean' },
    'no-semgrep': { type: 'boolean' },
    'no-zap': { type: 'boolean' },
    active: { type: 'boolean' },
    probe: { type: 'boolean' },
    kind: { type: 'string' },
    out: { type: 'string' },
    help: { type: 'boolean', short: 'h' },
  },
});

if (values.help) {
  console.log(USAGE);
  process.exit(0);
}
if (positionals[0] === 'doctor') {
  const tools = toolStatus();
  for (const [name, path] of Object.entries(tools)) console.log(`${path ? 'ok     ' : 'MISSING'} ${name}${path ? `  ${path}` : ''}`);
  process.exit(Object.values(tools).every(Boolean) ? 0 : 2);
}

const urls = positionals.filter((p) => /^https?:\/\//i.test(p));
const folders = positionals.filter((p) => !/^https?:\/\//i.test(p)).map((p) => resolve(p));
if (!urls.length && !folders.length) folders.push(process.cwd());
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

function record(name, target, result) {
  checks.push({ name, target: basename(target) || target, status: result.status, note: result.note });
  const project = folders.includes(target) ? label(target) : '';
  findings.push(...result.findings.map((f) => (project ? { ...f, target: project } : f)));
  console.log(`  ${name}: ${result.status}, ${result.findings.length} finding(s)${result.note ? ` (${result.note})` : ''}`);
}

for (const folder of folders) {
  console.log(`\nProject ${folder}`);
  const gates = auditGates(folder);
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
  record('trivy', folder, values['no-trivy'] ? { status: 'skipped', note: '--no-trivy', findings: [] } : runTrivy(folder));
  record('semgrep', folder, values['no-semgrep'] ? { status: 'skipped', note: '--no-semgrep', findings: [] } : runSemgrep(folder));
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
    record('email and DNS', url, isLocalHost(url) ? { status: 'ran', note: 'local address, nothing to look up', findings: [] } : { status: 'ran', note: '', findings: await checkDns(url) });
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
const path = writeReport(out, { when: new Date().toISOString(), checks, findings, endpoints, kinds, manual: [...manual] });
const counts = countBySeverity(findings);
console.log(`\n${Object.entries(counts).map(([s, n]) => `${n} ${s}`).join(', ')}`);
console.log(`Report: ${path}`);
process.exitCode = counts.critical + counts.high ? 1 : checks.some((c) => c.status !== 'ran') ? 2 : 0;
