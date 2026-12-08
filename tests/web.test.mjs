// Live checks: what they find, and the rules they must never break on someone's real site.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkDns, checkSite, cookieFindings, guardedFetch, pageFindings, SITE_BUDGET } from '../skills/security-spidey/scripts/lib/web.mjs';

const SECRET_MARKER = 'do-not-copy-this-value-7f3a';
const GOOD_HEADERS = {
  'content-type': 'text/html',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
};

/** A pretend site. Records every request; unknown paths answer 404 unless `fallback` is given. */
function mockSite(routes = {}, { fallback } = {}) {
  const calls = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body, redirect: init.redirect });
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise((r) => setTimeout(r, 1));
    inFlight--;
    const { pathname, protocol } = new URL(url);
    if (protocol === 'http:') return new Response(null, { status: 301, headers: { location: url.replace(/^http:/, 'https:') } });
    const route = routes[pathname] ?? fallback;
    return route ? route(init) : new Response('not here', { status: 404 });
  };
  return { fetchImpl, calls, maxInFlight: () => maxInFlight };
}
const html = (body, headers = {}) => () => new Response(body, { headers: { ...GOOD_HEADERS, ...headers } });

test('the guard refuses anything but reading from the one site', async () => {
  const site = mockSite({ '/': html('ok') });
  const send = guardedFetch('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, budget: 3 });
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) assert.throws(() => send('https://a.example/', { method }), /Refused/);
  assert.throws(() => send('https://b.example/'), /not the site/);
  assert.throws(() => send('https://a.example.b.example/'), /not the site/);
  assert.throws(() => send('file:///etc/passwd'), /not the site/);
  await send('https://a.example/', { body: 'x' });
  await send('http://a.example/', { method: 'HEAD' });
  await send('https://a.example/');
  assert.throws(() => send('https://a.example/'), /budget/);
  assert.equal(site.calls.length, 3);
  assert.ok(site.calls.every((c) => c.body === undefined && c.redirect === 'manual'));
});

test('a normal check only reads, one request at a time, and asks for no hidden files', async () => {
  const site = mockSite({ '/': html('<script src="/app.js"></script>'), '/app.js': () => new Response('console.log(1)') });
  await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0 });
  assert.ok(site.calls.every((c) => c.method === 'GET' && new URL(c.url).hostname === 'a.example'));
  assert.equal(site.maxInFlight(), 1);
  assert.ok(!site.calls.some((c) => /\.env|\.git|\.sql|\.zip|DS_Store|wp-config/.test(c.url)), 'no probe paths without --probe');
  assert.ok(!site.calls.some((c) => c.headers.origin), 'no forged Origin without --probe');
});

test('even with probes, the whole check stays inside its request budget', async () => {
  const scripts = Array.from({ length: 20 }, (_, i) => `<script src="/s${i}.js"></script>`).join('');
  const site = mockSite({ '/': html(scripts) }, { fallback: () => new Response('//# sourceMappingURL=x.map', { headers: { 'content-type': 'text/javascript' } }) });
  await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, probe: true });
  assert.ok(site.calls.length <= SITE_BUDGET, `${site.calls.length} requests`);
  assert.ok(site.calls.every((c) => c.method === 'GET'));
});

test('a redirect to another site is not followed', async () => {
  const site = mockSite({ '/': () => new Response(null, { status: 302, headers: { location: 'https://elsewhere.example/' } }) });
  await assert.rejects(checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0 }), /redirects to https:\/\/elsewhere\.example/);
  assert.ok(site.calls.every((c) => c.url.startsWith('https://a.example')));
});

test('probes find leaked files by their content, and never copy it', async () => {
  const site = mockSite({
    '/': html('<h1>hi</h1>'),
    '/.env': () => new Response(`DATABASE_URL=postgres://x\nSTRIPE_KEY=${SECRET_MARKER}\n`),
    '/.git/HEAD': () => new Response('ref: refs/heads/main\n'),
    '/backup.sql': () => new Response(`-- PostgreSQL database dump\nINSERT INTO users VALUES ('${SECRET_MARKER}');`),
    '/.DS_Store': () => new Response(Buffer.from([0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31, 0, 0])),
  });
  const findings = await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, probe: true });
  const titles = findings.filter((f) => f.tool === 'site' && f.severity !== 'info').map((f) => `${f.severity}: ${f.title} @ ${f.where}`).sort();
  assert.deepEqual(titles, [
    'critical: A database backup can be downloaded @ https://a.example/backup.sql',
    'critical: Your .env file can be downloaded @ https://a.example/.env',
    'critical: Your .git folder can be downloaded @ https://a.example/.git/HEAD',
    "low: A .DS_Store file lists your folder's files @ https://a.example/.DS_Store",
  ]);
  assert.ok(!JSON.stringify(findings).includes(SECRET_MARKER));
});

test('a site that answers every address with its home page is not reported as leaking', async () => {
  const site = mockSite({}, { fallback: html('<!doctype html><html><body>app</body></html>') });
  const findings = await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, probe: true });
  assert.deepEqual(findings.filter((f) => f.severity !== 'info').map((f) => f.title), []);
});

test('a forged Origin copied back with cookies allowed is reported as high', async () => {
  const site = mockSite({ '/': (init) => new Response('ok', { headers: { ...GOOD_HEADERS, ...(init.headers.origin ? { 'access-control-allow-origin': init.headers.origin, 'access-control-allow-credentials': 'true' } : {}) } }) });
  const findings = await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, probe: true });
  assert.deepEqual(findings.filter((f) => f.sheet === 'cors').map((f) => `${f.severity}: ${f.title}`), ['high: Any website can read your pages as a signed-in visitor']);
});

test('sign-in cookies without flags are named, never their value', () => {
  const found = cookieFindings([`session=${SECRET_MARKER}; Path=/`, 'csrftoken=abc; Path=/', 'theme=dark', 'sb-access-token=x; HttpOnly; Secure; SameSite=Lax'], 'https://a.example/');
  assert.deepEqual(found.map((f) => `${f.severity}: ${f.where}`), ['medium: https://a.example/ (cookie session)']);
  assert.match(found[0].fix, /HttpOnly, Secure, SameSite/);
  assert.ok(!JSON.stringify(found).includes(SECRET_MARKER));
});

test('the page HTML: outside scripts, plain-HTTP files and forms', () => {
  const page = `
    <script src="https://cdn.jsdelivr.net/npm/lib@1/x.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/ok@1/y.js" integrity="sha384-abc" crossorigin="anonymous"></script>
    <script src="https://js.stripe.com/v3/"></script>
    <script src="/own.js"></script>
    <img src="http://img.example/cat.png">
    <form action="http://a.example/login"><input type="password" name="p"></form>`;
  assert.deepEqual(pageFindings(page, 'https://a.example/').map((f) => `${f.severity}: ${f.title} @ ${f.where}`), [
    'low: Scripts from other sites load without an integrity check @ https://a.example/ (cdn.jsdelivr.net)',
    'medium: Page loads files over plain HTTP @ https://a.example/',
    'high: Form sends its answers over plain HTTP @ https://a.example/',
  ]);
  assert.deepEqual(pageFindings('<script src="https://js.stripe.com/v3/"></script><a href="http://x.example">x</a>', 'https://a.example/'), []);
});

test('security.txt and published source maps', async () => {
  const site = mockSite({
    '/': html('<script src="/app.js"></script>'),
    '/app.js': () => new Response('x()\n//# sourceMappingURL=app.js.map'),
    '/app.js.map': () => new Response('{"version":3,"sources":["src/a.ts"],"mappings":"AAAA"}'),
  });
  const titles = (await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0 })).filter((f) => f.tool === 'site').map((f) => `${f.severity}: ${f.title}`);
  assert.deepEqual(titles, ['info: No security.txt', 'low: Source maps can be downloaded from the live site']);

  const tidy = mockSite({ '/': html('<p>hi</p>'), '/.well-known/security.txt': () => new Response('Contact: mailto:security@a.example\nExpires: 2999-01-01T00:00:00Z\n') });
  assert.deepEqual((await checkSite('https://a.example', { fetchImpl: tidy.fetchImpl, delayMs: 0 })).filter((f) => f.tool === 'site'), []);
});

/** DNS answers from a table: name -> { txt, mx, cname, a }. */
function resolver(zone, { fail } = {}) {
  const look = (key) => async (name) => {
    if (fail === name) throw Object.assign(new Error('timeout'), { code: 'ETIMEOUT' });
    const value = zone[name]?.[key];
    if (value === undefined) throw Object.assign(new Error('no data'), { code: zone[name] ? 'ENODATA' : 'ENOTFOUND' });
    return value;
  };
  return { resolveTxt: look('txt'), resolveMx: look('mx'), resolveCname: look('cname'), resolve4: look('a'), resolve6: look('aaaa') };
}
const dnsTitles = async (zone, url = 'https://www.a.example/') => (await checkDns(url, { resolver: resolver(zone) })).map((f) => `${f.severity}: ${f.title} @ ${f.where}`);

test('email records: a domain that receives mail but has no SPF or DMARC can be faked', async () => {
  assert.deepEqual(await dnsTitles({ 'a.example': { mx: [{ exchange: 'mx.a.example', priority: 10 }] } }), [
    'medium: No SPF record: others can send email as your domain @ a.example (DNS TXT)',
    'medium: No DMARC record @ _dmarc.a.example (DNS TXT)',
    'info: No DKIM key found under the common names @ a.example (DNS TXT)',
  ]);
});

test('email records: +all, p=none, and a domain set up properly', async () => {
  assert.deepEqual(await dnsTitles({
    'a.example': { txt: [['v=spf1 include:_spf.google.com +all']], mx: [{ exchange: 'm', priority: 1 }] },
    '_dmarc.a.example': { txt: [['v=DMARC1; p=none; rua=mailto:d@a.example']] },
    'google._domainkey.a.example': { txt: [['v=DKIM1; k=rsa; p=MIIB']] },
  }), ['high: SPF lets any server send as you @ a.example (DNS TXT)', 'low: DMARC only watches, it does not stop fakes @ _dmarc.a.example (DNS TXT)']);
  assert.deepEqual(await dnsTitles({
    'a.example': { txt: [['v=spf1 include:_spf.goo', 'gle.com ~all']], mx: [{ exchange: 'm', priority: 1 }] },
    '_dmarc.a.example': { txt: [['v=DMARC1; p=reject']] },
    'selector1._domainkey.a.example': { txt: [['v=DKIM1; p=MIIB']] },
  }), []);
});

test('a name pointing at a hosting account that no longer exists is a takeover risk', async () => {
  const locked = { 'a.example': { txt: [['v=spf1 -all']] }, '_dmarc.a.example': { txt: [['v=DMARC1; p=reject']] } };
  assert.deepEqual(await dnsTitles({
    ...locked,
    'blog.a.example': { cname: ['oldblog.azurewebsites.net'] },
    'docs.a.example': { cname: ['a-docs.netlify.app'] },
    'a-docs.netlify.app': { a: ['192.0.2.1'] },
  }), ['high: A name on your domain points at a hosting account that no longer exists @ blog.a.example → oldblog.azurewebsites.net']);
});

test('a DNS lookup that fails is reported as a failure, not as a clean result', async () => {
  await assert.rejects(checkDns('https://a.example/', { resolver: resolver({}, { fail: 'a.example' }) }), /DNS lookup of a\.example failed/);
});

test('probes: a site archive and a wp-config copy, and an Origin echoed without cookies', async () => {
  const site = mockSite({
    '/': (init) => new Response('ok', { headers: { ...GOOD_HEADERS, ...(init.headers.origin ? { 'access-control-allow-origin': init.headers.origin } : {}) } }),
    '/site.zip': () => new Response(Buffer.from([0x50, 0x4b, 3, 4, 20, 0, 0, 0])),
    '/wp-config.php~': () => new Response(`<?php define('DB_PASSWORD', '${SECRET_MARKER}');`),
  });
  const findings = await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0, probe: true });
  assert.deepEqual(findings.filter((f) => f.tool === 'site' && f.severity !== 'info').map((f) => `${f.severity}: ${f.title} @ ${f.where}`).sort(), [
    'critical: A copy of wp-config.php can be read @ https://a.example/wp-config.php~',
    'high: An archive of the site can be downloaded @ https://a.example/site.zip',
    'low: Site copies any Origin back as allowed @ https://a.example',
  ]);
  assert.ok(!JSON.stringify(findings).includes(SECRET_MARKER));
});

test('an expired security.txt', async () => {
  const site = mockSite({ '/': html('<p>hi</p>'), '/.well-known/security.txt': () => new Response('Contact: mailto:s@a.example\nExpires: 2020-01-01T00:00:00Z\n') });
  const titles = (await checkSite('https://a.example', { fetchImpl: site.fetchImpl, delayMs: 0 })).filter((f) => f.tool === 'site').map((f) => `${f.severity}: ${f.title}`);
  assert.deepEqual(titles, ['low: security.txt has expired']);
});

test('email records: a domain with no mail at all, and two SPF records', async () => {
  assert.deepEqual(await dnsTitles({}), [
    'low: Domain that sends no email is not locked against fakes @ a.example (DNS TXT)',
    'low: No DMARC record @ _dmarc.a.example (DNS TXT)',
  ]);
  assert.deepEqual(await dnsTitles({
    'a.example': { txt: [['v=spf1 include:a.example ~all'], ['v=spf1 include:b.example ~all']], mx: [{ exchange: 'm', priority: 1 }] },
    '_dmarc.a.example': { txt: [['v=DMARC1; p=reject']] },
    'k1._domainkey.a.example': { txt: [['v=DKIM1; p=MIIB']] },
  }), ['medium: Two SPF records cancel each other out @ a.example (DNS TXT)']);
});

test('a sub-domain is judged by the domain that sends its mail, and DMARC falls back to the parent', async () => {
  const zone = {
    'example.co.in': { txt: [['v=spf1 include:_spf.google.com ~all']], mx: [{ exchange: 'm', priority: 1 }] },
    '_dmarc.example.co.in': { txt: [['v=DMARC1; p=reject']] },
    'google._domainkey.example.co.in': { txt: [['v=DKIM1; p=MIIB']] },
  };
  assert.deepEqual(await dnsTitles(zone, 'https://app.example.co.in/'), []);
  assert.deepEqual(await dnsTitles({ ...zone, 'app.example.co.in': { mx: [{ exchange: 'm2', priority: 1 }] } }, 'https://app.example.co.in/'),
    ['medium: No SPF record: others can send email as your domain @ app.example.co.in (DNS TXT)', 'info: No DKIM key found under the common names @ app.example.co.in (DNS TXT)']);
});

test('an address on a hosting platform gets no email-record findings: its owner cannot add DNS records there', async () => {
  assert.deepEqual(await dnsTitles({}, 'https://my-app.vercel.app/'), []);
  assert.deepEqual(await dnsTitles({}, 'https://shop.pages.dev/'), []);
});
