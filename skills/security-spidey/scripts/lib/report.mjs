// One report from every check. What did not run is said first, so a gap never reads as "all clear".
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

// OWASP Cheat Sheet Series (CC BY-SA 4.0): linked, not copied.
const SHEETS = {
  bots: 'Bot_Management_and_Anti-Automation',
  headers: 'HTTP_Headers',
  csp: 'Content_Security_Policy',
  hsts: 'HTTP_Strict_Transport_Security',
  deps: 'Vulnerable_Dependency_Management',
  secrets: 'Secrets_Management',
  injection: 'Injection_Prevention',
  xss: 'Cross_Site_Scripting_Prevention',
  csrf: 'Cross-Site_Request_Forgery_Prevention',
  docker: 'Docker_Security',
};
export const sheetUrl = (key) => `https://cheatsheetseries.owasp.org/cheatsheets/${SHEETS[key] ?? SHEETS.headers}_Cheat_Sheet.html`;

export function countBySeverity(findings) {
  return Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
}

/** The same problem in many places is one entry with a list of places. */
function grouped(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = `${f.severity}|${f.tool}|${f.title}`;
    if (!groups.has(key)) groups.set(key, { ...f, places: [] });
    groups.get(key).places.push(f.target ? `${f.target}: ${f.where}` : f.where);
  }
  return [...groups.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

const cell = (value) => String(value ?? '').replaceAll('|', '\\|').replace(/\s+/g, ' ');
const yes = (value) => (value ? 'yes' : '-');

export function renderMarkdown({ when, checks, findings, endpoints }) {
  const counts = countBySeverity(findings);
  const gaps = checks.filter((c) => c.status !== 'ran');
  const lines = [`# security-spidey report`, '', `${when}`, ''];

  if (gaps.length) {
    lines.push('> **Incomplete.** These checks did not run, so nothing here says their area is clean:');
    for (const c of gaps) lines.push(`> - ${c.name} on ${c.target}: ${c.status}${c.note ? ` (${c.note})` : ''}`);
    lines.push('');
  }
  lines.push(`**Findings:** ${SEVERITIES.map((s) => `${counts[s]} ${s}`).join(', ')}`, '', '## What ran', '', '| Check | Target | Result | Note |', '| --- | --- | --- | --- |');
  for (const c of checks) lines.push(`| ${c.name} | ${cell(c.target)} | ${c.status} | ${cell(c.note)} |`);

  const acting = endpoints.filter((e) => e.writes || e.email);
  if (acting.length) {
    lines.push('', '## Endpoints that can write or send', '', '"yes" means the code was seen to be reachable from the endpoint, not that every branch passes through it. Trace each one.', '', '| Endpoint | Writes | Email | Bot check | Login | Signed token | Rate limit |', '| --- | --- | --- | --- | --- | --- | --- |');
    const label = (e) => `${e.target ? `${e.target}: ` : ''}${e.file}${e.action ? `#${e.action}` : ''}`;
    for (const e of acting) lines.push(`| ${cell(label(e))} |${yes(e.writes)} | ${yes(e.email)} | ${yes(e.botCheck)} | ${yes(e.login)} | ${yes(e.signed)} | ${yes(e.rateLimit)} |`);
  }

  lines.push('', '## Findings', '');
  if (!findings.length) lines.push(gaps.length ? 'None from the checks that ran.' : 'None.');
  for (const f of grouped(findings)) {
    lines.push(`### [${f.severity}] ${f.title}`, '', `Found by ${f.tool}. [OWASP guidance](${sheetUrl(f.sheet)})`, '');
    for (const place of f.places.slice(0, 15)) lines.push(`- \`${place}\``);
    if (f.places.length > 15) lines.push(`- and ${f.places.length - 15} more (see report.json)`);
    if (f.detail) lines.push('', f.detail);
    if (f.fix) lines.push('', `**Fix:** ${f.fix}`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

export function writeReport(dir, result) {
  mkdirSync(dir, { recursive: true });
  // The report lists weaknesses. It must never be committed with the project.
  writeFileSync(join(dir, '.gitignore'), '*\n');
  writeFileSync(join(dir, 'report.json'), JSON.stringify(result, null, 2));
  const path = join(dir, 'report.md');
  writeFileSync(path, renderMarkdown(result));
  return path;
}
