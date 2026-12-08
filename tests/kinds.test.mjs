// One planted-holes fixture per kind of site, and a fixed twin that must stay quiet.
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditCode } from '../skills/security-spidey/scripts/lib/code.mjs';
import { auditGates } from '../skills/security-spidey/scripts/lib/gates.mjs';
import { detectKinds, indexProject } from '../skills/security-spidey/scripts/lib/project.mjs';

const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
function run(root) {
  const gates = auditGates(root);
  const project = indexProject(root);
  return { gates, code: auditCode(project, gates), kinds: detectKinds(project, { endpoints: gates.endpoints.length }).map((k) => k.kind) };
}
const lines = (findings) => findings.map((f) => `${f.severity}: ${f.title} @ ${f.where}`).sort();
const serious = (r) => [...r.gates.findings, ...r.code.findings].filter((f) => f.severity !== 'info');

const PLANTED = {
  'shop-open': {
    kind: 'shop',
    code: [
      'critical: Payment webhook accepts messages nobody signed @ app/api/webhooks/stripe/route.ts',
      'critical: Razorpay payment accepted without checking its signature @ app/api/razorpay/verify/route.ts:5',
      'high: Admin endpoint with no login seen @ app/api/admin/products/route.ts',
      'high: Card details pass through your own code @ components/CardForm.tsx:7',
      'high: Checkout can be driven by a script (card testing) @ app/api/checkout/route.ts',
      'high: Order marked paid because the browser came back @ app/checkout/success/page.tsx:5',
      'high: Price or amount comes from the browser @ app/api/checkout/route.ts',
      'high: Records fetched by ID without checking whose they are @ app/api/orders/[id]/route.ts',
      'info: Callers from outside that bot filtering must let through @ app/api/webhooks/stripe/route.ts (webhook)',
      'medium: Coupon or gift-card codes can be guessed @ app/api/coupon/route.ts',
      'medium: The same payment message can be counted twice @ app/api/webhooks/stripe/route.ts',
    ],
  },
  'community-open': {
    kind: 'community',
    code: [
      'high: A user can set their own role, plan or balance @ routes/account.js:25',
      'high: Passwords can be guessed without limit @ routes/account.js',
      'high: Server fetches any address a user gives it @ routes/media.js:19',
      'low: Reveals which emails have an account @ routes/account.js',
      'medium: Record updated with whatever the client sent @ routes/account.js:19',
      'medium: Sign-in cookie set without protective flags @ routes/account.js:13',
      'medium: Text shown as HTML without cleaning @ client/Post.jsx:3',
      'medium: Text shown as HTML without cleaning @ views/post.ejs:4',
      'medium: Uploaded photos keep their location data @ routes/media.js:11',
      'medium: Uploads accept any type and any size @ routes/media.js',
    ],
  },
  'portfolio-open': {
    kind: 'portfolio',
    code: [
      'critical: Secret file in the folder your site publishes @ .env',
      'high: Backup or database file in the folder your site publishes @ backup.sql',
      'high: Text a stranger typed goes into email sent as you @ functions/api/contact.js',
      'low: Source map in the folder your site publishes @ assets/app.js.map',
    ],
  },
  'supabase-open': {
    kind: 'hosted-db',
    code: [
      "critical: Secret key sent to every visitor's browser @ .env.local:2 (VITE_SUPABASE_SERVICE_ROLE_KEY)",
      "critical: Secret key sent to every visitor's browser @ src/lib/supabase.ts:4 (VITE_SUPABASE_SERVICE_ROLE_KEY)",
      'critical: Supabase admin client created in browser code @ src/lib/supabase.ts:4',
      'high: Users can edit their own role or plan @ supabase/migrations/001_init.sql:9',
      'high: View skips your row-level rules @ supabase/migrations/001_init.sql: member_emails',
      'medium: Public storage bucket @ supabase/migrations/001_init.sql: documents',
    ],
  },
  'firebase-open': {
    kind: 'hosted-db',
    code: [
      'critical: Firebase rules still in test mode @ firestore.rules:6',
      'critical: Realtime Database rule lets anyone write @ database.rules.json:4',
      'high: Any signed-in user can change anyone\'s data @ storage.rules:6',
      'high: Realtime Database rule lets anyone read @ database.rules.json:3',
    ],
  },
  'ai-open': {
    kind: 'ai',
    code: [
      'critical: Anyone can run up your AI bill @ app/api/chat/route.ts',
      'critical: Anyone can run up your AI bill @ app/api/models/route.ts',
      'high: AI output shown as HTML @ components/Chat.tsx:5',
      'low: No cap on how long an AI answer can be @ app/api/chat/route.ts',
      'low: No cap on how long an AI answer can be @ app/api/models/route.ts',
      'medium: User text reaches a model that can use tools @ app/api/chat/route.ts',
    ],
  },
  'lessons-open': {
    kind: 'hosted-db',
    code: [
      'high: Check lets requests through when it fails @ functions/_lib/limit.js:6',
      'high: Workflow runs text from an issue or pull request as a command @ .github/workflows/greet.yml:12',
      'info: Callers from outside that bot filtering must let through @ .github/workflows/greet.yml (scheduled job calling the site), vercel.json (Vercel cron jobs)',
      'medium: Import without a version in a deployed function @ supabase/functions/push/index.ts:2',
    ],
  },
};

for (const [name, { kind, code }] of Object.entries(PLANTED)) {
  const twin = name.replace('-open', '-fixed');
  test(`${name}: every planted hole is found, and nothing else`, () => {
    const result = run(fixture(name));
    assert.ok(result.kinds.includes(kind), `detected as ${kind}`);
    assert.deepEqual(lines(result.code.findings), code);
  });
  test(`${twin}: the fixed twin is not flagged`, () => {
    assert.deepEqual(lines(serious(run(fixture(twin)))), []);
  });
}

// A Windows checkout gives every fixture CRLF line endings: the results must not change.
function copyWithEndings(name, eol) {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-eol-'));
  cpSync(fixture(name), dir, { recursive: true });
  const convert = (d) => {
    for (const entry of readdirSync(d)) {
      const path = join(d, entry);
      if (statSync(path).isDirectory()) convert(path);
      else writeFileSync(path, readFileSync(path, 'utf8').replace(/\r?\n/g, eol));
    }
  };
  convert(dir);
  return dir;
}
for (const name of Object.keys(PLANTED).flatMap((n) => [n, n.replace('-open', '-fixed')])) {
  test(`${name}: the same findings with Windows line endings`, () => {
    const unix = copyWithEndings(name, '\n');
    const windows = copyWithEndings(name, '\r\n');
    try {
      const all = (r) => lines([...r.gates.findings, ...r.code.findings]);
      assert.deepEqual(all(run(windows)), all(run(unix)));
    } finally {
      rmSync(unix, { recursive: true, force: true });
      rmSync(windows, { recursive: true, force: true });
    }
  });
}

// Realistic key shapes are built here rather than committed, so the repository never holds one.
test('a live key or service_role key in browser code is found, and its value never copied', () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-keys-'));
  try {
    const stripe = ['sk', 'live', 'Z'.repeat(24)].join('_');
    const payload = Buffer.from(JSON.stringify({ role: 'service_role', iss: 'supabase' })).toString('base64url');
    const jwt = `eyJhbGciOiJIUzI1NiJ9.${payload}.${'s'.repeat(43)}`;
    const anon = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role: 'anon' })).toString('base64url')}.${'a'.repeat(43)}`;
    writeFileSync(join(dir, 'package.json'), '{"dependencies":{"react":"19.0.0"}}');
    writeFileSync(join(dir, 'pay.js'), `export const stripe = '${stripe}';\n`);
    writeFileSync(join(dir, 'db.js'), `export const key = '${jwt}';\nexport const anon = '${anon}';\n`);
    const found = run(dir).code.findings;
    assert.deepEqual(lines(found), [
      'critical: Stripe live secret key in code that reaches the browser @ pay.js:1',
      'critical: Supabase service_role key in code that reaches the browser @ db.js:1',
    ]);
    const text = JSON.stringify(found);
    assert.ok(!text.includes(stripe) && !text.includes(jwt), 'no key value in the findings');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the older fixtures give the lessons findings they were built to show', () => {
  const codeLines = (name) => lines(run(fixture(name)).code.findings);
  assert.deepEqual(codeLines('leaky'), ['high: Check passes when its secret is missing @ functions/_lib/bot.js:2']);
  assert.deepEqual(codeLines('hosted-db'), [
    'low: Database function with full rights has no fixed search_path @ supabase/migrations/001_init.sql: leave_message',
    'low: Database function with full rights has no fixed search_path @ supabase/migrations/001_init.sql: rename_note',
    'medium: This email can be sent again and again @ supabase/functions/notify/index.ts',
  ]);
  assert.deepEqual(codeLines('express-app'), ['medium: Record updated with whatever the client sent @ server.js:5']);
  for (const quiet of ['auth-library', 'guarded', 'named-guard']) assert.deepEqual(codeLines(quiet), [], quiet);
});

test('a public endpoint that sends text messages is treated like one that sends email', () => {
  const dir = mkdtempSync(join(tmpdir(), 'spidey-sms-'));
  try {
    cpSync(fixture('shop-fixed/package.json'), join(dir, 'package.json'));
    const route = join(dir, 'app', 'api', 'otp');
    mkdirSync(route, { recursive: true });
    writeFileSync(join(route, 'route.ts'), "import twilio from 'twilio';\nconst client = twilio(process.env.SID, process.env.TOKEN);\nexport async function POST(req: Request) {\n  const { phone } = await req.json();\n  await client.verify.v2.services(process.env.VERIFY!).verifications.create({ to: phone, channel: 'sms' });\n  return Response.json({ ok: true });\n}\n");
    const found = auditGates(dir).findings.map((f) => `${f.severity}: ${f.title} @ ${f.where}: ${f.detail}`);
    assert.deepEqual(found, ['critical: Public request with no bot check, login or signed token @ app/api/otp/route.ts: This endpoint writes data and sends text messages. Nothing visible stops a script from calling it in a loop.']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
