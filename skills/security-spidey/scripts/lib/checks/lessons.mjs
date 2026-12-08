// Holes that real incidents taught: checks that pass when they fail, stranger text in owner mail,
// emails that can be triggered again, deploys that fail to start, outside callers that edge bot
// filtering would block, and CI workflows a pull request can take over.
import { SIGNALS } from '../gates.mjs';
import { at, codeFiles, finding, fromRequest, requestNames } from './common.mjs';
import { BROWSER_CALLBACK } from './money.mjs';

const GUARD_NAME = /verify|captcha|turnstile|recaptcha|hcaptcha|bot|ratelimit|rate_limit|limiter|throttle|allow/i;

/** Top-level functions (and methods written at column 0 or 2) with their bodies, by name. */
function functionsOf(text) {
  const starts = [...text.matchAll(/^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?\s+([\w$]+)|(?:const|let)\s+([\w$]+)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[\w$]+)\s*=>)/gm)];
  return starts.map((m, i) => ({ name: m[1] ?? m[2], index: m.index, body: text.slice(m.index, starts[i + 1]?.index ?? text.length) }));
}

// Text anyone can set when they open an issue, pull request, comment or branch.
const UNTRUSTED = /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|head_commit|discussion|commits\[\d+\]|pages\[\d+\])\.[\w.]*(?:title|body|message|name|ref|label|email)\w*|head_ref)\s*\}\}/;

/** Index of the first `${{ untrusted }}` inside a run: block, or null. env: blocks are the safe way, so they are skipped. */
function injectedRun(text) {
  const lines = text.split('\n');
  let offset = 0;
  let indent = -1;
  for (const line of lines) {
    const run = line.match(/^(\s*)(?:-\s+)?run\s*:/);
    const depth = line.match(/^\s*/)[0].length;
    if (run) indent = run[1].length;
    else if (indent >= 0 && line.trim() && depth <= indent) indent = -1;
    const hit = indent >= 0 ? line.match(UNTRUSTED) : null;
    if (hit) return offset + hit.index;
    offset += line.length + 1;
  }
  return null;
}

export function auditLessons(project, ctx) {
  const findings = [];
  const add = (f) => findings.push(finding(f));
  const outside = [];

  for (const file of codeFiles(project)) {
    const text = file.text;
    for (const fn of functionsOf(text)) {
      if (!GUARD_NAME.test(fn.name ?? '')) continue;
      // Lesson: a check that silently passes when the checking service errors.
      const open = fn.body.match(/catch\s*(?:\([^)]*\))?\s*\{[^{}]{0,240}?(?:return\s+(?:true|\{\s*(?:success|ok|allowed)\s*:\s*true)|next\s*\(\s*\)|allowed\s*=\s*true)|\.catch\s*\(\s*(?:\([^)]*\)|\w+)?\s*=>\s*(?:true|\(?\s*\{\s*(?:success|ok|allowed)\s*:\s*true)/);
      if (open) add({ severity: 'high', title: 'Check lets requests through when it fails', where: at(file, text, fn.index + open.index), impact: 'When the checking service is slow or down, or a bot makes it error, every request is waved through.', fix: 'Treat an error as a failed check: return false (or refuse the request) in the catch.', verify: 'Point the check at an address that does not answer, on a local copy: the request must be refused.', sheet: 'bots' });
      // Lesson: a check that silently passes when its secret is missing.
      const noSecret = fn.body.match(/if\s*\(\s*!\s*(?:[\w$]+\??\.)*[\w$]*(?:SECRET|KEY|TOKEN)[\w$]*\s*\)\s*(?:\{\s*)?(?:return\s+(?:true|\{\s*(?:success|ok)\s*:\s*true)|next\s*\(\s*\))/);
      if (noSecret) add({ severity: 'high', title: 'Check passes when its secret is missing', where: at(file, text, fn.index + noSecret.index), impact: 'One lost setting (a new environment, a renamed variable) switches the protection off without anyone noticing.', fix: 'Refuse requests when the secret is missing in production, and log it loudly.', verify: 'Run a local copy without the secret: the protected request must be refused.', sheet: 'bots' });
    }

    // Lesson: imports with no version pass the upload and then fail to start.
    if (/(?:^|\/)(?:supabase\/functions|netlify\/edge-functions)\/|(?:^|\/)deno\.jsonc?$/.test(file.name) || /\bDeno\.\w+/.test(text)) {
      const unpinned = text.match(/['"](npm:(?:@[\w.-]+\/)?[\w.-]+|jsr:@[\w.-]+\/[\w.-]+|https:\/\/esm\.sh\/(?:@[\w.-]+\/)?[\w.-]+|https:\/\/deno\.land\/x\/[\w.-]+)(?:\/[^'"]*)?['"]/);
      if (unpinned) add({ severity: 'medium', title: 'Import without a version in a deployed function', where: at(file, text, unpinned.index), impact: 'The next deploy pulls whatever version is newest. A breaking release means the function uploads fine and then fails to start, so your site goes down without a code change.', detail: `${unpinned[1]} has no @version.`, fix: 'Pin an exact version (npm:web-push@3.6.7), and after each deploy call the function once and read its logs.', sheet: 'supply' });
    }
  }

  for (const unit of ctx.units) {
    const text = unit.text;
    if (!SIGNALS.email.test(text) && !/\b(?:messages\.create|sendSms|send_sms|sms\.send|verifications\.create)\s*\(/.test(text)) continue;
    const names = requestNames(text);
    const typed = fromRequest(names, 'name|firstName|first_name|lastName|fullName|full_name|message|note|notes|comment|text|subject|body|company|title|bio|reason|details|description');
    // Lesson: text a stranger typed appearing inside an email sent from the owner's address.
    const inMail = text.match(new RegExp(String.raw`\b(?:html|text|subject|react|body)\s*:\s*(?:\`[^\`]*\$\{\s*${typed}|[^,}\n]*\+\s*${typed}|${typed})`));
    const toCaller = new RegExp(String.raw`\bto\s*:\s*(?:\[\s*)?${fromRequest(names, 'email|to|recipient|address|phone|mobile')}`).test(text);
    if (inMail) {
      add({ severity: toCaller ? 'high' : 'medium', title: 'Text a stranger typed goes into email sent as you', where: unit.where, impact: toCaller ? 'Anyone can send an email from your address to anyone, with their own words and links in it: free phishing and spam under your name, and your domain ends up on block lists.' : 'Whatever a visitor typed lands in mail from your domain. Escaping stops markup, but mail apps still turn a bare web address into a link.', fix: 'Do not put typed text into mail sent to an address nobody has confirmed. Elsewhere, escape it and keep it out of the subject.', sheet: 'email' });
    }
    // Lesson: a "send the email" call that does not mark the row as sent.
    const send = /notify|send|mail|remind|invite|resend|confirm/i.test(unit.where);
    if (send && !SIGNALS.writes.test(text) && /\b(?:select|from\s*\(|findUnique|findFirst|findById|findOne|\.get\s*\(|\.eq\s*\()/i.test(text)) {
      add({ severity: 'medium', title: 'This email can be sent again and again', where: unit.where, impact: 'Nothing records that the message went out, so a script can call this as often as it likes: one inbox flooded, and your sending quota used up for everyone.', fix: 'Claim the send in one statement before sending (insert into notices ... on conflict do nothing returning id) and send only if a row came back. Keep the marker where the caller cannot edit it.', verify: 'Call it twice for the same record: the second call sends nothing.', sheet: 'email' });
    }
  }

  // Callers from outside: edge bot filtering must let these through.
  for (const file of project.files) {
    if (!file.text) continue;
    if (/^\.github\/workflows\/[\w.-]+\.ya?ml$/.test(file.name)) {
      if (/\bschedule\s*:/.test(file.text) && /\b(?:curl|wget|fetch|Invoke-WebRequest|http)\b[^\n]*https?:\/\//.test(file.text)) outside.push(`${file.name} (scheduled job calling the site)`);
      const injected = injectedRun(file.text);
      if (injected !== null) add({ severity: 'high', title: 'Workflow runs text from an issue or pull request as a command', where: at(file, file.text, injected), impact: 'Anyone who opens an issue or pull request can put a shell command in its title or body and run it with your repository secrets.', fix: 'Pass the value through env: and quote it ("$TITLE"), never ${{ }} inside run:.', sheet: 'ci' });
      const prt = file.text.match(/pull_request_target/);
      if (prt && /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)/.test(file.text)) add({ severity: 'critical', title: 'Workflow runs code from pull requests with your secrets', where: at(file, file.text, prt.index), impact: "A stranger's pull request runs with write access and your secrets, so they can steal them or push code.", fix: 'Use pull_request (not pull_request_target) for anything that checks out and runs the contributor\'s code.', sheet: 'ci' });
    }
    if (file.name === 'vercel.json' && /"crons"\s*:/.test(file.text)) outside.push('vercel.json (Vercel cron jobs)');
    if (/\bnet\.http_(?:post|get)\s*\(/.test(file.text) && file.name.endsWith('.sql')) outside.push(`${file.name} (database job calling a URL)`);
  }
  for (const unit of ctx.units) {
    if (BROWSER_CALLBACK.test(unit.text)) continue;
    if (/webhook|ipn|callback|telegram|discord|whatsapp|stripe|razorpay|paypal|cashfree/i.test(unit.where) || /stripe-signature|x-razorpay-signature|paypal-transmission|x-telegram-bot-api-secret-token|x-signature-ed25519|x-hub-signature/i.test(unit.text)) outside.push(`${unit.where} (webhook)`);
  }
  if (outside.length) {
    add({ severity: 'info', title: 'Callers from outside that bot filtering must let through', where: [...new Set(outside)].join(', '), impact: 'Edge bot filtering (for example Cloudflare Bot Fight Mode) can challenge these, silently breaking payments, bots or scheduled mail.', fix: 'Before turning bot filtering on, add a rule that skips it for these paths, or verify them by their signatures instead.', sheet: 'bots', confidence: 'seen' });
  }
  return findings;
}
