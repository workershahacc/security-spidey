// The bot-gate audit: which public requests can write data or send email, and what stands in the way.
// It reads code, never runs it. It finds candidates; a person or Claude still traces every branch.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { auditSql } from './database.mjs';
import { reachableText, readText, rel, walk } from './files.mjs';
import { NOT_DEPLOYED } from './project.mjs';

const SOURCE = /\.(?:[cm]?[jt]sx?|py|html|astro|svelte|vue)$/;
const SERVER_CANDIDATE = /\.(?:[cm]?[jt]sx?|py|astro|svelte)$/;

// Folders whose files are public routes whatever their code looks like.
const ROUTE_PATH = /(?:^|\/)supabase\/functions\/(?!_)[^/]+\/index\.[cm]?[jt]sx?$|(?:^|\/)(?:pages\/api|netlify\/(?:edge-)?functions)\/(?!(?:.*\/)?_)/;

// The first five declare a route. The rest only suggest that a file handles requests, so a helper
// that another endpoint already reaches is not counted a second time.
const ENDPOINT = [
  /export\s+(?:async\s+)?function\s+(?:onRequest(?:Post|Put|Patch|Delete)?|POST|PUT|PATCH|DELETE)\b/,
  /export\s+const\s+(?:onRequest(?:Post|Put|Patch|Delete)?|POST|PUT|PATCH|DELETE|actions)\b/,
  /\b(?:app|router|server|fastify|hono|api)\s*\.\s*(?:post|put|patch|delete|all)\s*\(\s*['"`/]/,
  /export\s*\{[^}]*\bas\s+(?:POST|PUT|PATCH|DELETE)\b/,
  /from\s+['"]https:\/\/deno\.land\/std[^'"]*\/http\/server\.ts['"]/,
  /\.method\s*[!=]==?\s*['"](?:POST|PUT|PATCH|DELETE)['"]/,
  /\bDeno\.serve\s*\(/,
  /export\s+default\s*\{[\s\S]{0,200}?\bfetch\s*\(/,
  /^\s*['"]use server['"]/m,
  /@\w+\.(?:post|put|patch|delete)\s*\(/,
  /methods\s*=\s*\[[^\]]*['"](?:POST|PUT|PATCH|DELETE)['"]/,
];
const DECLARES_ROUTE = ENDPOINT.slice(0, 5);
const SERVER_ACTIONS = /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use server['"]/;
const GET_ONLY = /\.method\s*!==?\s*['"]GET['"]/;

export const SIGNALS = {
  writes:
    /\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b|\bUPDATE\s+\w+\s+SET\b|\bDELETE\s+FROM\b|(?<!Object)\.(?:insert|upsert|create|createMany|insertOne|insertMany|updateOne|updateMany|deleteOne|deleteMany)\s*\(|\.from\(\s*['"]\w+['"]\s*\)[\s\S]{0,120}?\.(?:update|delete)\s*\(|\.(?:update|delete)\s*\(\s*\{\s*where\s*:|\b\w*KV\w*\.put\s*\(|\b(?:setDoc|addDoc|updateDoc)\s*\(/i,
  email:
    /api\.resend\.com|api\.sendgrid\.com|api\.postmarkapp\.com|api\.mailgun\.net|api\.brevo\.com|\bresend\.(?:emails|batch)\b|from\s+['"](?:resend|nodemailer|@sendgrid\/mail|postmark|mailgun\.js|@aws-sdk\/client-sesv?2?)['"]|\bsend(?:Mail|Email|_mail|_email)\w*\s*\(|\bsmtplib\b/i,
  // Text messages cost money per send, so a public SMS endpoint is a bill as well as spam.
  sms: /api\.twilio\.com|\bverifications\.create\s*\(|from\s+['"](?:twilio|@vonage\/server-sdk|plivo|msg91|africastalking|textlocal|@aws-sdk\/client-sns)['"]|require\(\s*['"](?:twilio|plivo)['"]\s*\)|\bsend_?(?:Sms|SMS|sms|Otp|OTP|otp)\w*\s*\(/,
  botCheck:
    /\bsiteverify\b|\bcheckBotId\s*\(|\bverify(?:Turnstile|Recaptcha|Captcha|HCaptcha)\w*\s*\(|\bverify_(?:turnstile|recaptcha|captcha|hcaptcha)\w*\s*\(|@arcjet\/|\bdetectBot\s*\(/i,
  login:
    /headers\.get\(\s*['"](?:authorization|cf-access-jwt-assertion)['"]\s*\)|headers\.authorization\b|headers(?:\.get\(|\[)\s*['"]authorization['"]|\b(?:getServerSession|getSession|requireAuth|requireAdmin|requireUser|currentUser|currentAdmin|verifyIdToken|getAuth|getUser|jwtVerify)\s*\(|\bjwt\.verify\s*\(|\bawait\s+auth\s*\(\s*\)|\blogin_required\b|\bDepends\(\s*get_current/,
  signed: /\bverify\w*(?:Token|Signature|Webhook)\w*\s*\(|\bconstructEvent\w*\s*\(|\bvalidate(?:Payment\w*|Webhook\w*)\s*\(|\bPGVerifyWebhookSignature\s*\(|webhooks\.unmarshal\s*\(|x-hub-signature|stripe-signature|svix-signature/,
  rateLimit: /rate[\s_-]?limit|\bthrottle/i,
  // Signs that some callers are refused. A name is not proof, so these lower a finding, never remove it.
  // An Origin check or a 403 is left out on purpose: a script sends whatever Origin it likes.
  guard:
    /\b(?:require|assert|ensure|has|check|verify|authori[sz]e|authenticate)\w*(?:Viewer|User|Auth(?!Env)|Session|Login|Admin|Owner|Member|Participant|Staff|SignedIn|Permission|Access|Secret)\w*\s*\(|\b(?:require|verify|check|assert)_\w*(?:user|auth|session|admin|owner|member|secret|token)\w*\s*\(|\b\w*secret_ok\b|\b(?:timingSafeEqual\w*|constantTimeEqual|safeEqual|safeCompare|compare_digest)\s*\(|crypto\.subtle\.verify\s*\(|\bstatus(?:_code)?\s*[:=]\s*401\b|,\s*401\s*[,)]|\b(?:HttpError|HTTPException)\(\s*401\b|\bUnauthorized\b|\bUNAUTHENTICATED\b|[!=]==\s*(?:[\w$]+\.)*[A-Z_]*SECRET\b|searchParams\.get\(\s*['"]state['"]\s*\)|\bNextAuth\s*\(/,
};

const SECRET_BRANCH = /if\s*\(\s*!\s*(?:[\w$]+\??\.)*[\w$]*(?:TURNSTILE|RECAPTCHA|HCAPTCHA|CAPTCHA)[\w$]*\s*\)\s*(?:\{\s*)?return\b/;
const CONDITIONAL_CHECK = /if\s*\(\s*!?\s*[A-Za-z_$][\w$.?]*\s*\)\s*\{[^{}]{0,240}?\bverify(?:Turnstile|Recaptcha|Captcha|HCaptcha)\w*\s*\(/;
const SECOND_FORMAT = /application\/x-www-form-urlencoded|multipart\/form-data|\.formData\s*\(\s*\)/;
const WIDGET = /challenges\.cloudflare\.com\/turnstile|\bcf-turnstile\b|\bg-recaptcha\b|\bh-captcha\b|react-turnstile|react-google-recaptcha/;

// Sign-in libraries serve their own routes, so there is no handler to trace: the settings decide.
function signInEmailFindings(name, text, add) {
  if (/\bbetterAuth\s*\(/.test(text) && /\bsendOnSignUp\s*:\s*true\b|\bmagicLink\s*\(|\bemailOTP\s*\(/.test(text) && !/\bcaptcha\s*\(/.test(text)) {
    add('critical', 'Sign-up emails any address and has no CAPTCHA', name, 'The sign-up route is public and mails whatever address is typed, so a script can create accounts and flood strangers.', "Add better-auth's captcha plugin with Turnstile.");
  }
  if (/\.auth\.(?:signUp|signInWithOtp|resetPasswordForEmail|resend)\s*\(/.test(text) && !/\bcaptchaToken\b/.test(text)) {
    add('high', 'Sign-in email can be requested without a CAPTCHA', name, 'These calls send mail to the address given, and a script can make them with the public key.', 'Turn on CAPTCHA protection in the Supabase dashboard and pass captchaToken.');
  }
  if (/from\s+['"](?:next-auth|@auth\/core)\/providers\/(?:email|resend|nodemailer)['"]/.test(text)) {
    add('high', 'Magic-link sign-in can email any address', name, 'The library route mails a link to whatever address is posted.', 'Check a Turnstile token before calling signIn, or limit who may receive links.');
  }
}

function platforms(root) {
  const has = (p) => existsSync(join(root, p));
  const pkg = readText(join(root, 'package.json'));
  const found = [];
  if (['wrangler.toml', 'wrangler.json', 'wrangler.jsonc', 'functions', 'public/_headers'].some(has)) found.push('cloudflare');
  if (has('vercel.json') || /"next"\s*:/.test(pkg)) found.push('vercel-or-next');
  if (['netlify.toml', 'netlify'].some(has)) found.push('netlify');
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
  const sql = [];

  for (const path of walk(root)) {
    const name = rel(root, path);
    if (name.endsWith('.sql') && !NOT_DEPLOYED.test(name)) sql.push({ name, text: readText(path) });
    if (!SOURCE.test(name) || NOT_DEPLOYED.test(name)) continue;
    const own = readText(path);
    if (!widgetAt && WIDGET.test(own)) widgetAt = name;
    if (SIGNALS.botCheck.test(own)) verifiedSomewhere = true;
    signInEmailFindings(name, own, add);

    const isRoute =
      ROUTE_PATH.test(name) ||
      (/^api\/(?!(?:.*\/)?_)/.test(name) && /\bexport\s+default\b|\bmodule\.exports\b/.test(own)) ||
      (/(?:^|\/)app\/routes\//.test(name) && /export\s+(?:async\s+)?(?:function|const)\s+action\b/.test(own));
    if (!SERVER_CANDIDATE.test(name) || !(isRoute || ENDPOINT.some((re) => re.test(own))) || GET_ONLY.test(own)) continue;

    const reached = name.endsWith('.py') ? { text: own, files: new Set([path]) } : reachableText(root, path);
    candidates.push({ path, name, own, declares: isRoute || DECLARES_ROUTE.some((re) => re.test(own)), ...reached });
  }

  const isHelper = (c) => !c.declares && candidates.some((other) => other !== c && other.files.has(c.path));

  // Every exported server action is a public POST of its own, so one guarded action cannot cover another.
  const units = candidates.filter((c) => !isHelper(c)).flatMap((c) => {
    const actions = SERVER_ACTIONS.test(c.own) ? [...c.own.matchAll(/^export\s+(?:async\s+function|const)\s+([\w$]+)/gm)].map((m) => m[1]) : [];
    if (!actions.length) return [{ file: c.name, where: c.name, own: c.own, text: c.text, files: c.files }];
    return actions.map((action) => {
      const { text, files } = reachableText(root, c.path, action);
      return { file: c.name, action, where: `${c.name}#${action}`, own: text, text, files };
    });
  });

  for (const { file, action, where: name, own, text: all } of units) {
    const seen = Object.fromEntries(Object.entries(SIGNALS).map(([key, re]) => [key, re.test(all)]));
    endpoints.push({ file, action, ...seen });
    const sends = seen.email || seen.sms;
    if (!seen.writes && !sends) continue;

    const acts = [seen.writes && 'writes data', seen.email && 'sends email', seen.sms && 'sends text messages'].filter(Boolean).join(' and ');
    if (!seen.botCheck) {
      const gated = seen.login || seen.signed;
      if (gated && !sends) continue; // writes only, behind a login or signed token
      if (gated || seen.guard) {
        add('medium', 'No bot check: confirm every branch refuses strangers', name, `This endpoint ${acts}. A login or secret check was seen, but not which branches pass through it.`, 'Trace each branch to its write or email and confirm a stranger is refused first.');
      } else {
        add(
          sends || !seen.rateLimit ? 'critical' : 'high',
          'Public request with no bot check, login or signed token',
          name,
          `This endpoint ${acts}. ${seen.rateLimit ? 'A rate limit is the only brake, and a bot rotating networks or posting slowly stays under it.' : 'Nothing visible stops a script from calling it in a loop.'}`,
          'Verify a Turnstile (or equivalent) token on the server before any write or email, or require a login or a signed token.',
        );
      }
      continue;
    }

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

  findings.push(...auditSql(sql));

  const found = platforms(root);
  if (existsSync(join(root, 'supabase/functions')) || /"@supabase\//.test(readText(join(root, 'package.json')))) {
    findings.push({ tool: 'bot-gate', severity: 'info', title: 'Supabase: check sign-up settings in the dashboard', where: 'Authentication settings', detail: 'The auth service answers the public key directly, whatever your pages offer. Code cannot show these settings.', fix: 'Turn off the email provider if unused, and turn on CAPTCHA protection.', sheet: 'bots' });
  }
  if (found.includes('express') && !/"helmet"\s*:/.test(readText(join(root, 'package.json')))) {
    findings.push({ tool: 'bot-gate', severity: 'medium', title: 'Express app without Helmet', where: 'package.json', detail: 'Helmet sets the standard security response headers.', fix: 'npm install helmet, then app.use(helmet()) before the routes.', sheet: 'headers' });
  }

  // units: each public request with the code it reaches, for the other code checks to reuse.
  return { findings, endpoints, platforms: found, units };
}
