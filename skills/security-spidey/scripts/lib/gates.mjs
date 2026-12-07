// The bot-gate audit: which public requests can write data or send email, and what stands in the way.
// It reads code, never runs it. It finds candidates; a person or Claude still traces every branch.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { reachableText, readText, rel, walk } from './files.mjs';

const SOURCE = /\.(?:[cm]?[jt]sx?|py|html|astro|svelte|vue)$/;
const SERVER_CANDIDATE = /\.(?:[cm]?[jt]sx?|py|astro|svelte)$/;
// Tests, build scripts and docs are not what visitors can reach.
const NOT_DEPLOYED = /(?:^|\/)(?:test|tests|__tests__|__mocks__|e2e|fixtures|scripts|docs|examples)\/|\.(?:test|spec)\.\w+$/;

// The first three declare a route. The rest only suggest that a file handles requests, so a helper
// that another endpoint already reaches is not counted a second time.
const ENDPOINT = [
  /export\s+(?:async\s+)?function\s+(?:onRequest(?:Post|Put|Patch|Delete)?|POST|PUT|PATCH|DELETE)\b/,
  /export\s+const\s+(?:onRequest(?:Post|Put|Patch|Delete)?|POST|PUT|PATCH|DELETE|actions)\b/,
  /\b(?:app|router|server|fastify|hono|api)\s*\.\s*(?:post|put|patch|delete|all)\s*\(\s*['"`/]/,
  /\.method\s*[!=]==?\s*['"](?:POST|PUT|PATCH|DELETE)['"]/,
  /\bDeno\.serve\s*\(/,
  /export\s+default\s*\{[\s\S]{0,200}?\bfetch\s*\(/,
  /^\s*['"]use server['"]/m,
  /@\w+\.(?:post|put|patch|delete)\s*\(/,
  /methods\s*=\s*\[[^\]]*['"](?:POST|PUT|PATCH|DELETE)['"]/,
];
const DECLARES_ROUTE = ENDPOINT.slice(0, 3);
const GET_ONLY = /\.method\s*!==?\s*['"]GET['"]/;

const SIGNALS = {
  writes:
    /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b|\bUPDATE\s+\w+\s+SET\b|\bDELETE\s+FROM\b|(?<!Object)\.(?:insert|upsert|create|createMany|insertOne|insertMany|updateOne|updateMany|deleteOne|deleteMany)\s*\(|\.from\(\s*['"]\w+['"]\s*\)[\s\S]{0,120}?\.(?:update|delete)\s*\(|\b\w*KV\w*\.put\s*\(|\b(?:setDoc|addDoc|updateDoc)\s*\(/i,
  email:
    /api\.resend\.com|api\.sendgrid\.com|api\.postmarkapp\.com|api\.mailgun\.net|api\.brevo\.com|\bresend\.(?:emails|batch)\b|from\s+['"](?:resend|nodemailer|@sendgrid\/mail|postmark|mailgun\.js|@aws-sdk\/client-sesv?2?)['"]|\bsend(?:Mail|Email|_mail|_email)\w*\s*\(|\bsmtplib\b/i,
  botCheck:
    /\bsiteverify\b|\bcheckBotId\s*\(|\bverify(?:Turnstile|Recaptcha|Captcha|HCaptcha)\w*\s*\(|\bverify_(?:turnstile|recaptcha|captcha|hcaptcha)\w*\s*\(|@arcjet\/|\bdetectBot\s*\(/i,
  login:
    /headers\.get\(\s*['"](?:authorization|cf-access-jwt-assertion)['"]\s*\)|headers\.authorization\b|headers(?:\.get\(|\[)\s*['"]authorization['"]|\b(?:getServerSession|getSession|requireAuth|requireAdmin|requireUser|currentUser|currentAdmin|verifyIdToken|getAuth|getUser|jwtVerify)\s*\(|\bjwt\.verify\s*\(|\bawait\s+auth\s*\(\s*\)|\blogin_required\b|\bDepends\(\s*get_current/,
  signed: /\bverify\w*(?:Token|Signature|Webhook)\w*\s*\(|\bconstructEvent\w*\s*\(|x-hub-signature|stripe-signature|svix-signature/,
  rateLimit: /rate[\s_-]?limit|\bthrottle/i,
};

const SECRET_BRANCH = /if\s*\(\s*!\s*(?:[\w$]+\??\.)*[\w$]*(?:TURNSTILE|RECAPTCHA|HCAPTCHA|CAPTCHA)[\w$]*\s*\)\s*(?:\{\s*)?return\b/;
const CONDITIONAL_CHECK = /if\s*\(\s*!?\s*[A-Za-z_$][\w$.?]*\s*\)\s*\{[^{}]{0,240}?\bverify(?:Turnstile|Recaptcha|Captcha|HCaptcha)\w*\s*\(/;
const SECOND_FORMAT = /application\/x-www-form-urlencoded|multipart\/form-data|\.formData\s*\(\s*\)/;
const WIDGET = /challenges\.cloudflare\.com\/turnstile|\bcf-turnstile\b|\bg-recaptcha\b|\bh-captcha\b|react-turnstile|react-google-recaptcha/;

function platforms(root) {
  const has = (p) => existsSync(join(root, p));
  const pkg = readText(join(root, 'package.json'));
  const found = [];
  if (['wrangler.toml', 'wrangler.json', 'wrangler.jsonc', 'functions', 'public/_headers'].some(has)) found.push('cloudflare');
  if (has('vercel.json') || /"next"\s*:/.test(pkg)) found.push('vercel-or-next');
  if (['Dockerfile', 'docker-compose.yml', 'compose.yaml', 'nginx.conf'].some(has)) found.push('self-hosted');
  if (/"express"\s*:/.test(pkg)) found.push('express');
  return found;
}

export function auditGates(root) {
  const endpoints = [];
  const findings = [];
  const add = (severity, title, where, detail, fix) => findings.push({ tool: 'bot-gate', severity, title, where, detail, fix, sheet: 'bots' });

  let widgetAt = null;
  let verifiedSomewhere = false;
  const candidates = [];

  for (const path of walk(root)) {
    const name = rel(root, path);
    if (!SOURCE.test(name) || NOT_DEPLOYED.test(name)) continue;
    const own = readText(path);
    if (!widgetAt && WIDGET.test(own)) widgetAt = name;
    if (SIGNALS.botCheck.test(own)) verifiedSomewhere = true;
    if (!SERVER_CANDIDATE.test(name) || !ENDPOINT.some((re) => re.test(own)) || GET_ONLY.test(own)) continue;

    const reached = name.endsWith('.py') ? { text: own, files: new Set([path]) } : reachableText(root, path);
    candidates.push({ path, name, own, ...reached });
  }

  const isHelper = (c) => !DECLARES_ROUTE.some((re) => re.test(c.own)) && candidates.some((other) => other !== c && other.files.has(c.path));

  for (const { name, own, text: all } of candidates.filter((c) => !isHelper(c))) {
    const seen = Object.fromEntries(Object.entries(SIGNALS).map(([key, re]) => [key, re.test(all)]));
    endpoints.push({ file: name, ...seen });
    if (!seen.writes && !seen.email) continue;

    const acts = [seen.writes && 'writes data', seen.email && 'sends email'].filter(Boolean).join(' and ');
    if (!seen.botCheck && !seen.login && !seen.signed) {
      add(
        seen.email || !seen.rateLimit ? 'critical' : 'high',
        'Public request with no bot check, login or signed token',
        name,
        `This endpoint ${acts}. ${seen.rateLimit ? 'A rate limit is the only brake, and a bot rotating networks or posting slowly stays under it.' : 'Nothing visible stops a script from calling it in a loop.'}`,
        'Verify a Turnstile (or equivalent) token on the server before any write or email, or require a login or a signed token.',
      );
      continue;
    }
    if (!seen.botCheck) continue; // behind a login or signed token

    if (CONDITIONAL_CHECK.test(all)) {
      add('high', 'Bot check runs only on some requests', name, `This endpoint ${acts}, and the bot check sits inside an "if". Every request that takes the other branch skips it.`, 'Run the check on every branch that writes or sends; refuse the branches that cannot run it.');
    }
    if (SIGNALS.writes.test(own) && !SIGNALS.botCheck.test(own)) {
      add('medium', 'Writes directly while the bot check lives in a helper', name, 'This file writes on its own, and the check is only in a function it calls. A branch that writes here may never reach it.', 'Trace each branch to its write and confirm the check runs first.');
    }
    if (SECOND_FORMAT.test(all)) {
      add('medium', 'Second body format on a bot-checked endpoint', name, 'Form-encoded or multipart posts are handled. A common hole: the JSON path is checked and the form path is not.', 'Confirm the form path verifies a token, or refuse it.');
    }
    if (SECRET_BRANCH.test(all)) {
      add('medium', 'Bot check has a missing-secret branch', name, 'The check behaves differently when its secret is not set. If that branch lets the request through, one lost setting opens the endpoint.', 'In production, refuse requests when the secret is missing.');
    }
  }

  if (widgetAt && !verifiedSomewhere) {
    add('critical', 'Bot widget shown, but no server code verifies its token', widgetAt, 'A widget in the page does nothing against a script that posts straight to the server.', 'Verify the token with the provider on the server and refuse the request if it fails.');
  }

  const found = platforms(root);
  if (found.includes('express') && !/"helmet"\s*:/.test(readText(join(root, 'package.json')))) {
    findings.push({ tool: 'bot-gate', severity: 'medium', title: 'Express app without Helmet', where: 'package.json', detail: 'Helmet sets the standard security response headers.', fix: 'npm install helmet, then app.use(helmet()) before the routes.', sheet: 'headers' });
  }

  return { findings, endpoints, platforms: found };
}
