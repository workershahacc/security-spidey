// One report from every check, written for the site's owner rather than for a security team.
// What did not run is said first and again at the end, so a gap never reads as "all clear".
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
  payments: 'Third_Party_Payment_Gateway_Integration',
  webhooks: 'Webhook_Security',
  access: 'Authorization',
  idor: 'Insecure_Direct_Object_Reference_Prevention',
  mass: 'Mass_Assignment',
  uploads: 'File_Upload',
  ssrf: 'Server_Side_Request_Forgery_Prevention',
  llm: 'LLM_Prompt_Injection_Prevention',
  sessions: 'Session_Management',
  auth: 'Authentication',
  reset: 'Forgot_Password',
  cors: 'CORS_Security',
  takeover: 'Subdomain_Takeover_Prevention',
  scripts: 'Third_Party_Javascript_Management',
  ci: 'GitHub_Actions_Security',
  disclosure: 'Vulnerability_Disclosure',
  email: 'Email_Validation_and_Verification',
  logic: 'Business_Logic_Security',
  database: 'Database_Security',
  serverless: 'Serverless_FaaS_Security',
  supply: 'NPM_Security',
  tls: 'Transport_Layer_Security',
};
export const sheetUrl = (key) => `https://cheatsheetseries.owasp.org/cheatsheets/${SHEETS[key] ?? SHEETS.headers}_Cheat_Sheet.html`;

// What could happen, when a check did not say it more precisely.
const IMPACT = {
  bots: 'Scripts can fill your database with junk or use your site to send email, without ever loading your pages.',
  headers: 'Makes other attacks on your visitors (injected scripts, framing, downgrade to plain HTTP) easier.',
  csp: 'If anyone gets a script into a page, the browser will run it for every visitor.',
  hsts: "A visitor on a hostile network can be served a fake copy of your site over plain HTTP.",
  deps: 'Attackers scan for this package version and use the published exploit.',
  secrets: 'Anyone who sees this file can use the key as you: read data, send mail or run up bills.',
  injection: 'Typed input may run as code or a database query.',
  xss: "Someone's typed text could run as a script in other visitors' browsers and act as them.",
  csrf: 'Another site could make a signed-in visitor take actions without meaning to.',
  docker: 'The container or server is easier to break into or escape from.',
  ci: 'A pull request or a compromised action could steal your repository secrets or publish code as you.',
};

const SURE = {
  pattern: 'Pattern match in the code. Trace it before calling it real.',
  traced: 'Traced through the code.',
  seen: 'Seen directly (on the live site, in DNS or in the files).',
  database: 'Matches a published vulnerability for the version you use.',
};
const DEFAULT_VERIFY = "Run security-spidey again: this finding should be gone, and the project's own checks should still pass.";

// Findings that are certain and severe come before ones that are severe and only suspected.
const CERTAINTY = ['seen', 'traced', 'database', 'pattern'];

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
  const rank = (f) => SEVERITIES.indexOf(f.severity) * 10 + Math.max(0, CERTAINTY.indexOf(f.confidence ?? 'pattern'));
  return [...groups.values()].sort((a, b) => rank(a) - rank(b));
}

const cell = (value) => String(value ?? '').replaceAll('|', '\\|').replace(/\s+/g, ' ');
const yes = (value) => (value ? 'yes' : '-');
// Scanners describe the flaw; this tool's own checks already describe the consequence in `detail`.
const SCANNERS = new Set(['trivy', 'semgrep', 'zap', 'betterleaks', 'zizmor']);
const impactOf = (f) => f.impact ?? (SCANNERS.has(f.tool) ? (IMPACT[f.sheet] ?? f.detail) : f.detail);

export function renderMarkdown({ when, checks, findings, endpoints, kinds = [], manual = [], scope }) {
  const counts = countBySeverity(findings);
  const gaps = checks.filter((c) => c.status !== 'ran');
  const groups = grouped(findings);
  const lines = [`# security-spidey report`, '', `${when}`, ''];

  if (gaps.length) {
    lines.push('> **Incomplete.** These checks did not run, so nothing here says their area is clean:');
    for (const c of gaps) lines.push(`> - ${c.name} on ${c.target}: ${c.status}${c.note ? ` (${c.note})` : ''}`);
    lines.push('');
  }
  if (scope) lines.push(`> **Partial check.** ${scope}`, '');

  if (kinds.length) {
    lines.push(`**What this looks like:** ${kinds.map((k) => `${k.label} [\`${k.kind}\`] (${k.evidence.join('; ')})`).join('; ')}. If that is wrong, run again with \`--kind\`.`, '');
  } else {
    lines.push('**What this looks like:** no particular kind of site was recognised. Run again with `--kind` (for example `--kind shop,community`) so the guidance fits.', '');
  }
  lines.push(`**Findings:** ${SEVERITIES.map((s) => `${counts[s]} ${s}`).join(', ')}`, '');

  const top = groups.filter((g) => g.severity !== 'info').slice(0, 3);
  if (top.length) {
    lines.push('## Worst first', '');
    top.forEach((f, i) => lines.push(`${i + 1}. **${f.title}** (${f.severity}). ${impactOf(f)} Where: \`${f.places[0]}\`${f.places.length > 1 ? ` and ${f.places.length - 1} more` : ''}.`));
    lines.push('');
  }

  lines.push('## What ran', '', '| Check | Target | Result | Note |', '| --- | --- | --- | --- |');
  for (const c of checks) lines.push(`| ${c.name} | ${cell(c.target)} | ${c.status} | ${cell(c.note)} |`);

  const acting = endpoints.filter((e) => e.writes || e.email || e.sms);
  if (acting.length) {
    lines.push('', '## Endpoints that can write or send', '', '"yes" means the code was seen to be reachable from the endpoint, not that every branch passes through it. Trace each one.', '', '| Endpoint | Writes | Email or SMS | Bot check | Login | Signed token | Rate limit |', '| --- | --- | --- | --- | --- | --- | --- |');
    const label = (e) => `${e.target ? `${e.target}: ` : ''}${e.file}${e.action ? `#${e.action}` : ''}`;
    for (const e of acting) lines.push(`| ${cell(label(e))} |${yes(e.writes)} | ${yes(e.email || e.sms)} | ${yes(e.botCheck)} | ${yes(e.login)} | ${yes(e.signed)} | ${yes(e.rateLimit)} |`);
  }

  lines.push('', '## Findings', '');
  if (!findings.length) lines.push(gaps.length ? 'None from the checks that ran.' : 'None from these checks. That is not a promise that the site cannot be attacked: see "Not checked" below.');
  for (const f of groups) {
    lines.push(`### [${f.severity}] ${f.title}`, '', `**What could happen:** ${impactOf(f)}`, '');
    for (const place of f.places.slice(0, 15)) lines.push(`- \`${place}\``);
    if (f.places.length > 15) lines.push(`- and ${f.places.length - 15} more (see report.json)`);
    if (f.detail && f.detail !== impactOf(f)) lines.push('', f.detail);
    lines.push('', `**How sure:** ${SURE[f.confidence ?? 'pattern']}`);
    if (f.fix) lines.push('', `**Fix:** ${f.fix}`);
    lines.push('', `**Confirm the fix:** ${f.verify ?? DEFAULT_VERIFY}`, '', (f.guide ? `[Guidance](${f.guide})` : `[OWASP guidance](${sheetUrl(f.sheet)})`), '');
  }

  lines.push('## Not checked', '', 'Nothing below was looked at by this run. Check these yourself or ask Claude to trace them.', '');
  for (const c of gaps) lines.push(`- ${c.name} on ${c.target}: ${c.status}${c.note ? ` (${c.note})` : ''}.`);
  for (const item of manual) lines.push(`- ${item}`);
  lines.push(
    '- Logic only a person can judge: who should see which record, what a fair limit is, what happens when two requests arrive at once.',
    '- Code paths the patterns do not recognise (unusual frameworks, generated routes). The endpoint table is a starting list.',
  );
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
