// Live checks on a site you own. Only GET and HEAD, only to that site's own host, a few at a time:
// nothing is ever submitted. Every request goes through guardedFetch, which enforces this.
// The header list is Helmet's defaults (https://github.com/helmetjs/helmet). The probe paths follow
// ideas in projectdiscovery/nuclei-templates (MIT); see CREDITS.md.
import { promises as dns } from 'node:dns';

const OTHER_HELMET_HEADERS = [
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'origin-agent-cluster',
  'x-dns-prefetch-control',
  'x-download-options',
  'x-permitted-cross-domain-policies',
  'x-xss-protection',
];

/** Most requests one site check may send, probes included. */
export const SITE_BUDGET = 40;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/**
 * A fetch that can only read from one host. It refuses any other method, any other host and any
 * request past the budget, sends one request at a time with a pause between them, never follows
 * redirects by itself and never sends a body.
 */
export function guardedFetch(site, { fetchImpl = fetch, budget = SITE_BUDGET, delayMs = 250 } = {}) {
  const host = new URL(site).hostname;
  let used = 0;
  let queue = Promise.resolve();
  const send = (url, { method = 'GET', headers = {} } = {}) => {
    if (method !== 'GET' && method !== 'HEAD') throw new Error(`Refused ${method}: live checks only read.`);
    const target = new URL(url);
    if (!/^https?:$/.test(target.protocol) || target.hostname !== host) throw new Error(`Refused ${target.href}: not the site being checked.`);
    if (++used > budget) throw new Error(`Refused ${target.href}: the budget of ${budget} requests is used up.`);
    const init = { method, headers: { 'user-agent': 'security-spidey', ...headers }, redirect: 'manual', signal: AbortSignal.timeout(20_000) };
    const response = queue.then(() => fetchImpl(target.href, init));
    queue = response.catch(() => {}).then(() => sleep(delayMs));
    return response;
  };
  send.used = () => used;
  return send;
}

/** Follow up to three redirects, but only on the same host (guardedFetch refuses the rest). */
async function follow(send, url) {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    const response = await send(current);
    const location = response.headers.get('location');
    if (response.status < 300 || response.status >= 400 || !location) return { response, url: current };
    const next = new URL(location, current);
    if (next.hostname !== new URL(url).hostname) return { response, url: current, away: next.origin };
    current = next.href;
  }
  throw new Error(`${url} redirects more than three times`);
}

/** Read at most `max` bytes, then stop downloading. */
async function readCapped(response, max) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
  }
  await reader.cancel().catch(() => {});
  return Buffer.concat(chunks).subarray(0, max);
}

const site = (severity, title, where, impact, fix, extra = {}) => ({ tool: 'site', severity, title, where, impact, detail: impact, fix, confidence: 'seen', ...extra });

export function headerFindings(headers, url) {
  const findings = [];
  const add = (severity, title, detail, fix, sheet = 'headers') => findings.push({ tool: 'headers', severity, title, where: url, detail, fix, sheet, confidence: 'seen' });
  const csp = headers.get('content-security-policy') ?? '';

  if (!csp) add('medium', 'No Content-Security-Policy', 'Injected scripts run unrestricted.', "Start from default-src 'self' and widen only what breaks.", 'csp');
  else {
    const directive = (name) => csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `));
    const scripts = directive('script-src') ?? directive('default-src') ?? '';
    if (scripts.includes("'unsafe-inline'") && !/'nonce-|'sha\d{3}-/.test(scripts)) add('medium', "CSP allows 'unsafe-inline' scripts", scripts, 'Move inline scripts to files, or allow them by nonce or hash.', 'csp');
    if (scripts.includes("'unsafe-eval'")) add('medium', "CSP allows 'unsafe-eval'", scripts, "Remove 'unsafe-eval'.", 'csp');
  }
  if (url.startsWith('https:') && !headers.get('strict-transport-security')) add('medium', 'No Strict-Transport-Security', 'Browsers may still try plain HTTP first.', 'Strict-Transport-Security: max-age=31536000; includeSubDomains', 'hsts');
  if ((headers.get('x-content-type-options') ?? '').toLowerCase() !== 'nosniff') add('medium', 'No X-Content-Type-Options: nosniff', 'Browsers may guess a file type and run it.', 'X-Content-Type-Options: nosniff');
  if (!headers.get('x-frame-options') && !/frame-ancestors/.test(csp)) add('medium', 'Page can be framed by other sites', 'Neither X-Frame-Options nor frame-ancestors is set.', "frame-ancestors 'none' in the CSP, or X-Frame-Options: DENY");
  if (!headers.get('referrer-policy')) add('low', 'No Referrer-Policy', 'Full addresses may leak to other sites.', 'Referrer-Policy: strict-origin-when-cross-origin');
  if (headers.get('x-powered-by')) add('low', 'X-Powered-By names the server software', headers.get('x-powered-by'), 'Remove the header.');
  const missing = OTHER_HELMET_HEADERS.filter((h) => !headers.get(h));
  if (missing.length) add('info', 'Other Helmet default headers not set', missing.join(', '), 'Add them if nothing on the site depends on their absence.');
  return findings;
}

const SESSION_COOKIE = /sess|sid\b|token|auth|jwt|login|remember|^sb-|identity/i;
const READABLE_ON_PURPOSE = /csrf|xsrf/i;

/** Flags on the cookies the site sets. Names only: a cookie's value is never read into a finding. */
export function cookieFindings(setCookies, url) {
  const findings = [];
  for (const line of setCookies) {
    const [pair, ...attrs] = line.split(';');
    const name = pair.split('=')[0].trim();
    const flags = attrs.map((a) => a.trim().toLowerCase());
    const has = (flag) => flags.some((f) => f === flag || f.startsWith(`${flag}=`));
    if (!SESSION_COOKIE.test(name) || READABLE_ON_PURPOSE.test(name)) continue;
    const missing = [!has('httponly') && 'HttpOnly', url.startsWith('https:') && !has('secure') && 'Secure', !has('samesite') && 'SameSite'].filter(Boolean);
    if (!missing.length) continue;
    const serious = missing.includes('HttpOnly') || missing.includes('Secure');
    findings.push(site(serious ? 'medium' : 'low', 'Sign-in cookie set without protective flags', `${url} (cookie ${name})`,
      `Without ${missing.join(', ')}, a script injected into a page can read the cookie, it can travel over plain HTTP, or another site can make signed-in visitors take actions.`,
      `Set ${missing.join(', ')} on cookie "${name}" (HttpOnly; Secure; SameSite=Lax at least).`,
      { sheet: 'sessions', verify: 'Load the site with the browser developer tools open, Application > Cookies: the flags show as ticked.' }));
  }
  return findings;
}

// These providers change their script without changing its address, so an integrity hash would break it.
const NO_SRI_POSSIBLE = /(^|\.)(stripe\.com|razorpay\.com|googletagmanager\.com|google-analytics\.com|google\.com|gstatic\.com|cloudflare\.com|cloudflareinsights\.com|hcaptcha\.com|paypal\.com|paddle\.com|lemonsqueezy\.com|clerk\.(?:com|dev|accounts\.dev)|plausible\.io|posthog\.com|vercel-scripts\.com|intercom\.io|crisp\.chat)$/;
const tagsOf = (html, name) => html.match(new RegExp(`<${name}\\b[^>]*>`, 'gi')) ?? [];
const attr = (tag, name) => tag.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'))?.slice(1).find((v) => v !== undefined);

/** What the page's own HTML gives away: outside scripts without integrity, plain-HTTP loads and forms. */
export function pageFindings(html, url) {
  const findings = [];
  const page = new URL(url);
  const sameSite = (host) => host === page.hostname || host.endsWith(`.${page.hostname.replace(/^www\./, '')}`);

  const outside = new Set();
  for (const tag of tagsOf(html, 'script')) {
    const src = attr(tag, 'src');
    if (!src || attr(tag, 'integrity')) continue;
    let host;
    try { host = new URL(src, url).hostname; } catch { continue; }
    if (!sameSite(host) && !NO_SRI_POSSIBLE.test(host)) outside.add(host);
  }
  if (outside.size) {
    findings.push(site('low', 'Scripts from other sites load without an integrity check', `${url} (${[...outside].slice(0, 5).join(', ')})`,
      'If one of those sites is hacked or its address changes hands, its script runs on your pages with full access to your visitors.',
      'Self-host the script, or pin an exact version and add integrity="sha384-..." with crossorigin="anonymous". Limit the rest with a Content-Security-Policy.',
      { sheet: 'scripts' }));
  }

  if (page.protocol === 'https:') {
    const plain = ['script', 'img', 'iframe', 'audio', 'video', 'source', 'embed'].flatMap((n) => tagsOf(html, n)).filter((t) => /^http:\/\//i.test(attr(t, 'src') ?? ''));
    if (plain.length) {
      findings.push(site('medium', 'Page loads files over plain HTTP', url,
        'Anyone on the same Wi-Fi can swap those files. A swapped script takes over the page.',
        'Load every file over https:// (or a relative address).', { sheet: 'tls' }));
    }
  }
  const plainForms = tagsOf(html, 'form').filter((t) => /^http:\/\//i.test(attr(t, 'action') ?? ''));
  if (plainForms.length) {
    const password = /<input\b[^>]*\btype\s*=\s*["']?password/i.test(html);
    findings.push(site(password ? 'high' : 'medium', 'Form sends its answers over plain HTTP', url,
      password ? 'Passwords typed into this page cross the network unencrypted.' : 'What visitors type crosses the network unencrypted.',
      'Point the form action at an https:// address.', { sheet: 'tls' }));
  }
  return findings;
}

const isHtml = (response) => /html/i.test(response.headers.get('content-type') ?? '');
const MAP_LINK = /\/[/*][#@]\s*sourceMappingURL=([^\s*]+)/;

/** Unlinked files that should never be public. `looks` checks the first bytes so a catch-all page does not count. */
const EXPOSED = [
  { paths: ['/.env', '/.env.local', '/.env.production'], looks: (t) => /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(t) && !/<html|<!doctype/i.test(t),
    severity: 'critical', title: 'Your .env file can be downloaded', impact: 'Whatever keys and passwords it holds belong to anyone who asks for the file.', fix: 'Remove it from the published folder or block it at the host, then change every key it held.', sheet: 'secrets' },
  { paths: ['/.git/config', '/.git/HEAD'], looks: (t) => /^\[core\]/m.test(t) || /^ref: refs\//.test(t),
    severity: 'critical', title: 'Your .git folder can be downloaded', impact: 'Your whole source code and its history, including any key ever committed, can be rebuilt from it.', fix: 'Publish a build folder instead of the repository, or block /.git at the host. Change any key that was ever committed.', sheet: 'secrets' },
  { paths: ['/backup.sql', '/dump.sql', '/database.sql', '/db.sql'], looks: (t) => /CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump/i.test(t),
    severity: 'critical', title: 'A database backup can be downloaded', impact: 'Everything in your database, usually including users and their emails, is in the file.', fix: 'Delete it from the server and keep backups somewhere the site does not serve.', sheet: 'database' },
  { paths: ['/backup.zip', '/site.zip', '/www.zip'], looks: (t, bytes) => bytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 3, 4])),
    severity: 'high', title: 'An archive of the site can be downloaded', impact: 'It usually holds the source code and its config files, keys included.', fix: 'Delete it from the server.', sheet: 'secrets' },
  { paths: ['/wp-config.php.bak', '/wp-config.php~', '/wp-config.php.save'], looks: (t) => /DB_PASSWORD/.test(t),
    severity: 'critical', title: 'A copy of wp-config.php can be read', impact: 'The database password and the WordPress secret keys are in it.', fix: 'Delete the copy, then change the database password and the keys.', sheet: 'secrets' },
  { paths: ['/.DS_Store'], looks: (t, bytes) => bytes.subarray(0, 8).equals(Buffer.from([0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31])),
    severity: 'low', title: "A .DS_Store file lists your folder's files", impact: 'It names files a link never points to, which tells an attacker what else to ask for.', fix: 'Delete it and add .DS_Store to .gitignore.', sheet: 'secrets' },
];

async function probeFiles(send, origin) {
  const findings = [];
  for (const exposed of EXPOSED) {
    const hits = [];
    for (const path of exposed.paths) {
      const response = await send(`${origin}${path}`);
      if (response.status !== 200) { await response.body?.cancel().catch(() => {}); continue; }
      const bytes = await readCapped(response, 1024);
      // Checked and dropped here: the content never reaches a finding, a log or the report.
      if (exposed.looks(bytes.toString('utf8'), bytes)) hits.push(path);
    }
    if (hits.length) {
      findings.push(site(exposed.severity, exposed.title, hits.map((p) => `${origin}${p}`).join(', '), exposed.impact, exposed.fix,
        { sheet: exposed.sheet, verify: `Open ${origin}${hits[0]} in a private window: it must answer 404 or 403.` }));
    }
  }
  return findings;
}

const FORGED_ORIGIN = 'https://security-spidey-origin-check.invalid';

async function probeCors(send, url) {
  const findings = [];
  for (const origin of [FORGED_ORIGIN, 'null']) {
    const response = await send(url, { headers: { origin } });
    await response.body?.cancel().catch(() => {});
    const allowed = response.headers.get('access-control-allow-origin');
    const credentials = (response.headers.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';
    if (allowed !== origin) continue;
    findings.push(credentials
      ? site('high', 'Any website can read your pages as a signed-in visitor', url,
        `The site answers a made-up origin (${origin}) with permission to read the reply with the visitor's cookies, so any page a signed-in user opens can read their data from your site.`,
        'Allow only your own origins by exact match. Never copy the Origin header back, and never allow "null".',
        { sheet: 'cors', verify: `curl -s -I -H "Origin: ${origin}" ${url}: Access-Control-Allow-Origin must not echo it.` })
      : site('low', 'Site copies any Origin back as allowed', url,
        'Other websites can read these replies. It does no harm while no cookies or private data are involved, but it becomes a hole the day they are.',
        'Allow only your own origins by exact match.', { sheet: 'cors' }));
    break;
  }
  return findings;
}

/**
 * Passive, low-rate checks of a live site: headers, cookies, what its HTML loads, security.txt and
 * published source maps. With `probe` (asked for each project), it also asks for well-known files
 * nothing links to and sends a made-up Origin.
 */
export async function checkSite(url, { fetchImpl = fetch, probe = false, delayMs = 250, budget = SITE_BUDGET } = {}) {
  const send = guardedFetch(url, { fetchImpl, budget, delayMs });
  const { response, url: final, away } = await follow(send, url);
  if (away) throw new Error(`${url} redirects to ${away}. Check that address instead if it is yours.`);
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  const html = isHtml(response) ? (await readCapped(response, 2_000_000)).toString('utf8') : '';
  if (!html) await response.body?.cancel().catch(() => {});
  const findings = [
    ...headerFindings(response.headers, final),
    ...cookieFindings(response.headers.getSetCookie?.() ?? [], final),
    ...pageFindings(html, final),
  ];
  const origin = new URL(final).origin;

  if (final.startsWith('https:')) {
    try {
      const plain = await send(final.replace(/^https:/, 'http:'));
      await plain.body?.cancel().catch(() => {});
      if (!(plain.status >= 300 && plain.status < 400 && (plain.headers.get('location') ?? '').startsWith('https:'))) {
        findings.push({ tool: 'headers', severity: 'medium', title: 'Plain HTTP is not redirected to HTTPS', where: url, detail: `http answered ${plain.status}`, fix: 'Redirect every HTTP request to HTTPS.', sheet: 'hsts', confidence: 'seen' });
      }
    } catch (err) {
      if (/^Refused/.test(err.message)) throw err;
      // Nothing listening on plain HTTP is fine.
    }
  }

  const txt = await send(`${origin}/.well-known/security.txt`);
  const contact = txt.status === 200 ? (await readCapped(txt, 8192)).toString('utf8') : '';
  if (txt.status !== 200) await txt.body?.cancel().catch(() => {});
  if (!/^Contact:/im.test(contact)) {
    findings.push(site('info', 'No security.txt', `${origin}/.well-known/security.txt`,
      'Someone who finds a hole has no published way to tell you, so the report may go nowhere or go public.',
      'Publish /.well-known/security.txt with a Contact: line and an Expires: date (securitytxt.org).', { sheet: 'disclosure' }));
  } else {
    const expires = Date.parse(contact.match(/^Expires:\s*(.+)$/im)?.[1] ?? '');
    if (Number.isFinite(expires) && expires < Date.now()) {
      findings.push(site('low', 'security.txt has expired', `${origin}/.well-known/security.txt`, 'An expired file tells reporters the contact may be dead.', 'Update the Expires: date.', { sheet: 'disclosure' }));
    }
  }

  // Source maps for the site's own scripts. Only the first bytes of a map are read.
  const scripts = tagsOf(html, 'script').map((t) => attr(t, 'src')).filter(Boolean)
    .map((src) => { try { return new URL(src, final); } catch { return null; } })
    .filter((u) => u && u.hostname === new URL(final).hostname).slice(0, 5);
  const maps = [];
  for (const script of scripts) {
    const js = await send(script.href);
    if (js.status !== 200) { await js.body?.cancel().catch(() => {}); continue; }
    const linked = js.headers.get('sourcemap') ?? js.headers.get('x-sourcemap') ?? (await readCapped(js, 5_000_000)).toString('utf8').match(MAP_LINK)?.[1];
    if (!linked || linked.startsWith('data:')) continue;
    const map = new URL(linked, script);
    if (map.hostname !== script.hostname) continue;
    const answer = await send(map.href);
    const head = answer.status === 200 ? (await readCapped(answer, 256)).toString('utf8') : '';
    if (answer.status !== 200) await answer.body?.cancel().catch(() => {});
    if (/"version"\s*:\s*3/.test(head) && /"(?:sources|mappings|names|file)"/.test(head)) maps.push(map.href);
  }
  if (maps.length) {
    findings.push(site('low', 'Source maps can be downloaded from the live site', maps.join(', '),
      'Your original source code, comments included, is readable by anyone, which makes hunting for holes easier.',
      "Turn source maps off for production, or use 'hidden' maps uploaded only to your error tracker.", { sheet: 'secrets' }));
  }

  if (probe) findings.push(...await probeFiles(send, origin), ...await probeCors(send, final));
  return findings;
}

const TAKEOVER_PRONE = /\.(?:github\.io|herokuapp\.com|herokudns\.com|azurewebsites\.net|cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|elasticbeanstalk\.com|s3\.amazonaws\.com|s3-website[.-][\w.-]+\.amazonaws\.com|cloudfront\.net|surge\.sh|bitbucket\.io|ghost\.io|pantheonsite\.io|readthedocs\.io|netlify\.app|vercel\.app|fly\.dev|onrender\.com|webflow\.io|myshopify\.com|wordpress\.com|wpengine\.com|helpscoutdocs\.com|zendesk\.com|freshdesk\.com|statuspage\.io|uservoice\.com|unbouncepages\.com|tumblr\.com|strikinglydns\.com|wixdns\.net)\.?$/i;
const SIBLINGS = ['www', 'app', 'api', 'blog', 'docs', 'shop', 'store', 'status', 'help', 'support', 'mail', 'staging', 'dev', 'beta', 'admin', 'cdn'];
const DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'default', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'resend', 'mandrill', 'smtp', 'zoho'];
/** Addresses on a hosting platform. The platform owns their DNS, so its owner cannot add email records there. */
export const PLATFORM_HOST = /\.(?:vercel\.app|netlify\.app|pages\.dev|workers\.dev|github\.io|gitlab\.io|onrender\.com|fly\.dev|herokuapp\.com|web\.app|firebaseapp\.com|supabase\.co|railway\.app|azurewebsites\.net|azurestaticapps\.net|replit\.app|repl\.co|lovable\.app|glitch\.me|surge\.sh|wixsite\.com|webflow\.io|framer\.website|framer\.app|carrd\.co|myshopify\.com|wordpress\.com|blogspot\.com|deno\.dev|amplifyapp\.com|cloudfront\.net|appspot\.com|run\.app)$/i;
// Two-label public suffixes (co.uk, co.in, com.au): the walk up a name stops before them.
const TWO_LABEL_SUFFIX = /^(?:co|com|net|org|ac|gov|edu|ltd|plc|gen|firm|ind)\.[a-z]{2}$/i;
const NOT_FOUND = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN', 'ENONAME']);

const dnsFinding = (severity, title, where, impact, fix, extra = {}) => ({ tool: 'dns', severity, title, where, impact, detail: impact, fix, confidence: 'seen', sheet: 'email', ...extra });
const EMAIL_GUIDE = 'https://www.m3aawg.org/sites/default/files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf';

/**
 * Public DNS records only; the site itself is not contacted. Email spoofing (SPF, DMARC, DKIM) for
 * the domain, and names under it that point at a hosting service where nothing exists any more.
 */
export async function checkDns(url, { resolver = dns } = {}) {
  const host = new URL(url).hostname;
  if (PLATFORM_HOST.test(host)) return [];
  const ask = async (method, name) => {
    try {
      return await resolver[method](name);
    } catch (err) {
      if (NOT_FOUND.has(err.code)) return [];
      throw new Error(`DNS lookup of ${name} failed (${err.code ?? err.message})`);
    }
  };
  const findings = [];
  // app.example.com usually sends mail as example.com: use the first name up the chain that has
  // mail records, or the shortest one when none has any.
  const labels = host.replace(/^www\./, '').split('.');
  const candidates = labels.slice(0, -1).map((_, i) => labels.slice(i).join('.')).filter((name) => name.includes('.') && !TWO_LABEL_SUFFIX.test(name));
  let domain = candidates.at(-1) ?? host;
  let txt = [];
  let mx = [];
  for (const name of candidates) {
    const records = (await ask('resolveTxt', name)).map((chunks) => chunks.join(''));
    const exchanges = await ask('resolveMx', name);
    if (exchanges.length || records.some((r) => /^v=spf1(\s|$)/i.test(r))) {
      [domain, txt, mx] = [name, records, exchanges];
      break;
    }
    if (name === domain) [txt, mx] = [records, exchanges];
  }
  const spf = txt.filter((r) => /^v=spf1(\s|$)/i.test(r));
  // Receivers fall back to the parent domain's DMARC record, so look there too.
  let dmarc;
  let dmarcAt = domain;
  for (const name of candidates.slice(candidates.indexOf(domain))) {
    dmarc = (await ask('resolveTxt', `_dmarc.${name}`)).map((c) => c.join('')).find((r) => /^v=DMARC1/i.test(r));
    if (dmarc) {
      dmarcAt = name;
      break;
    }
  }
  // "v=spf1 -all" is how a domain says it sends no email at all.
  const sends = mx.length > 0 || spf.some((r) => !/^v=spf1\s+-all\s*$/i.test(r));
  const guide = { guide: EMAIL_GUIDE };

  if (!spf.length) {
    findings.push(sends
      ? dnsFinding('medium', 'No SPF record: others can send email as your domain', `${domain} (DNS TXT)`, 'Anyone can send email that claims to come from your domain, and more of your real email lands in spam.', 'Add one TXT record v=spf1 listing your mail providers and ending in -all or ~all (your provider gives the exact line).', guide)
      : dnsFinding('low', 'Domain that sends no email is not locked against fakes', `${domain} (DNS TXT)`, 'Scammers can send email in your name, and nothing tells receivers to refuse it.', 'Add TXT v=spf1 -all, and a DMARC record with p=reject.', guide));
  } else if (spf.length > 1) {
    findings.push(dnsFinding('medium', 'Two SPF records cancel each other out', `${domain} (DNS TXT)`, 'Receivers treat two SPF records as an error, so neither one protects you.', 'Merge them into one v=spf1 record.', guide));
  } else if (/(^|\s)\+?all(\s|$)/i.test(spf[0])) {
    findings.push(dnsFinding('high', 'SPF lets any server send as you', `${domain} (DNS TXT)`, 'The record ends in +all, which tells receivers every server on the internet may send your email.', 'End the record with -all or ~all.', guide));
  }
  if (!dmarc) {
    findings.push(dnsFinding(sends ? 'medium' : 'low', 'No DMARC record', `_dmarc.${domain} (DNS TXT)`, 'Receivers are not told what to do with email that fails SPF or DKIM, so fakes are often delivered.', 'Add TXT _dmarc with v=DMARC1; p=quarantine (p=reject once reports look clean) and a rua= address for reports.', guide));
  } else if (/;\s*p\s*=\s*none/i.test(dmarc)) {
    findings.push(dnsFinding('low', 'DMARC only watches, it does not stop fakes', `_dmarc.${dmarcAt} (DNS TXT)`, 'With p=none, email that fails the checks is still delivered.', 'Move to p=quarantine, then p=reject, once the reports show your own mail passes.', guide));
  }
  if (sends) {
    let dkim = false;
    for (const selector of DKIM_SELECTORS) {
      const record = (await ask('resolveTxt', `${selector}._domainkey.${domain}`)).map((c) => c.join(''));
      if (record.some((r) => /p=/.test(r))) { dkim = true; break; }
    }
    if (!dkim) findings.push(dnsFinding('info', 'No DKIM key found under the common names', `${domain} (DNS TXT)`, 'DKIM proves an email really came from you. It may be set up under a name this check does not try.', "Look up your mail provider's DKIM setup and confirm a selector._domainkey record exists.", guide));
  }

  const apex = candidates.at(-1) ?? host;
  for (const name of [...new Set([host, domain, apex, ...SIBLINGS.map((s) => `${s}.${apex}`)])]) {
    const [target] = await ask('resolveCname', name);
    if (!target || !TAKEOVER_PRONE.test(target)) continue;
    const answers = [...await ask('resolve4', target), ...await ask('resolve6', target)];
    if (answers.length) continue;
    findings.push(dnsFinding('high', 'A name on your domain points at a hosting account that no longer exists', `${name} → ${target}`,
      'Anyone can open an account with that service under the same name and serve their own pages, with your cookies and your reputation, on your domain.',
      `Delete the DNS record for ${name}, or claim ${target} again with the service.`,
      { sheet: 'takeover', guide: 'https://github.com/EdOverflow/can-i-take-over-xyz', verify: `nslookup ${name}: it must not point at ${target}.` }));
  }
  return findings;
}
