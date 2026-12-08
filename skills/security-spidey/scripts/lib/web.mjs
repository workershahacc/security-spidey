// Live checks on a site you own. GET requests only: nothing is ever submitted.
// The header list is Helmet's defaults (https://github.com/helmetjs/helmet).

const OTHER_HELMET_HEADERS = [
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'origin-agent-cluster',
  'x-dns-prefetch-control',
  'x-download-options',
  'x-permitted-cross-domain-policies',
  'x-xss-protection',
];

const get = (fetchImpl, url, extra = {}) => fetchImpl(url, { method: 'GET', headers: { 'user-agent': 'security-spidey' }, signal: AbortSignal.timeout(20_000), ...extra });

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

export async function checkSite(url, fetchImpl = fetch) {
  const response = await get(fetchImpl, url);
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  const findings = headerFindings(response.headers, response.url || url);

  if (url.startsWith('https:')) {
    try {
      const plain = await get(fetchImpl, url.replace(/^https:/, 'http:'), { redirect: 'manual' });
      if (!(plain.status >= 300 && plain.status < 400 && (plain.headers.get('location') ?? '').startsWith('https:'))) {
        findings.push({ tool: 'headers', severity: 'medium', title: 'Plain HTTP is not redirected to HTTPS', where: url, detail: `http answered ${plain.status}`, fix: 'Redirect every HTTP request to HTTPS.', sheet: 'hsts', confidence: 'seen' });
      }
    } catch {
      // Nothing listening on plain HTTP is fine.
    }
  }
  return findings;
}
