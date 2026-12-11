// One small planted project per check that the kind fixtures do not reach.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { auditCode } from '../skills/security-spidey/scripts/lib/code.mjs';
import { auditGates } from '../skills/security-spidey/scripts/lib/gates.mjs';
import { indexProject } from '../skills/security-spidey/scripts/lib/project.mjs';

/** Write the files into a throwaway folder and return the code findings as "severity: title @ where". */
function scan(files) {
  const root = mkdtempSync(join(tmpdir(), 'spidey-check-'));
  try {
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), text);
    }
    const gates = auditGates(root);
    return auditCode(indexProject(root), gates).findings.map((f) => `${f.severity}: ${f.title} @ ${f.where}`).sort();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
const NEXT = { 'package.json': '{"dependencies":{"next":"16.0.0","openai":"6.0.0","stripe":"20.0.0"}}' };
const chat = (guard) => `import OpenAI from 'openai';\n${guard.imports ?? ''}\nconst openai = new OpenAI();\nexport async function POST(req: Request) {\n${guard.body}\n  const { message } = await req.json();\n  const answer = await openai.chat.completions.create({ model: 'gpt-5', max_tokens: 500, messages: [{ role: 'user', content: message }] });\n  return Response.json(answer);\n}\n`;

test('AI calls: a login with no limit, and a limit with no login', () => {
  assert.deepEqual(scan({ ...NEXT, 'app/api/chat/route.ts': chat({ imports: "import { getServerSession } from 'next-auth';", body: '  const session = await getServerSession();\n  if (!session) return new Response(null, { status: 401 });' }) }),
    ['medium: No per-user limit on AI calls @ app/api/chat/route.ts']);
  assert.deepEqual(scan({ ...NEXT, 'app/api/chat/route.ts': chat({ imports: "import { Ratelimit } from '@upstash/ratelimit';\nconst ratelimit = Ratelimit.slidingWindow(5, '1 m');", body: "  const { success } = await ratelimit.limit(req.headers.get('x-forwarded-for') ?? 'anon');\n  if (!success) return new Response(null, { status: 429 });" }) }),
    ['high: AI endpoint relies on a rate limit alone @ app/api/chat/route.ts']);
  assert.deepEqual(scan({ ...NEXT, 'app/api/chat/route.ts': chat({ imports: "import { getServerSession } from 'next-auth';\nimport { Ratelimit } from '@upstash/ratelimit';\nconst ratelimit = Ratelimit.slidingWindow(5, '1 m');", body: '  const session = await getServerSession();\n  if (!session) return new Response(null, { status: 401 });\n  const { success } = await ratelimit.limit(session.user.id);\n  if (!success) return new Response(null, { status: 429 });' }) }),
    []);
});

const webhook = (verify) => `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) {\n  const body = await req.text();\n  const event = ${verify};\n  if (event.type === 'checkout.session.completed') await markPaid(event.id, event.data.object.id);\n  return new Response('ok');\n}\nasync function markPaid(eventId: string, id: string) { await db.query('insert into processed_events (id) values ($1) on conflict do nothing', [eventId]); await db.query('update orders set paid = true where session = $1', [id]); }\n`;

test('payment webhooks: signature switched off, and no time limit', () => {
  assert.deepEqual(scan({ ...NEXT, 'app/api/webhooks/stripe/route.ts': webhook('stripe.webhooks.constructEventWithoutVerification(body)') }),
    ['critical: Webhook signature check is switched off @ app/api/webhooks/stripe/route.ts', 'info: Callers from outside that bot filtering must let through @ app/api/webhooks/stripe/route.ts (webhook)']);
  assert.deepEqual(scan({ ...NEXT, 'app/api/webhooks/stripe/route.ts': webhook("stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.WH!, 0)") }),
    ['info: Callers from outside that bot filtering must let through @ app/api/webhooks/stripe/route.ts (webhook)', 'medium: Webhook signature has no time limit @ app/api/webhooks/stripe/route.ts']);
  assert.deepEqual(scan({ ...NEXT, 'app/api/webhooks/stripe/route.ts': webhook("stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.WH!)") }), ['info: Callers from outside that bot filtering must let through @ app/api/webhooks/stripe/route.ts (webhook)']);
});

test('Firestore: a rule anyone can write', () => {
  assert.deepEqual(scan({ 'firebase.json': '{}', 'firestore.rules': "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /guestbook/{id} {\n      allow read, write: if true;\n    }\n  }\n}\n" }),
    ['critical: Firebase rule lets anyone write @ firestore.rules:5']);
});

test('Supabase SQL: a rule that trusts user_metadata, and a definer function running built SQL', () => {
  const sql = `create policy "admins read all" on public.notes for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

create or replace function public.search(q text) returns setof notes
language plpgsql security definer set search_path = '' as $$
begin
  return query execute 'select * from public.notes where body like ''%' || q || '%''';
end;
$$;

create or replace function public.sort_notes(col text) returns setof notes
language plpgsql security definer set search_path = '' as $$
declare stmt text;
begin
  stmt := 'select * from public.notes order by ' || col;
  return query execute stmt;
end;
$$;
`;
  assert.deepEqual(scan({ 'supabase/config.toml': '', 'supabase/migrations/001.sql': sql }), [
    'high: Database function runs SQL built from its arguments @ supabase/migrations/001.sql: search',
    'high: Database function runs SQL built from its arguments @ supabase/migrations/001.sql: sort_notes',
    'high: Database rule trusts data users can edit @ supabase/migrations/001.sql:1',
  ]);
  const fixed = `create policy "admins read all" on public.notes for select using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create or replace function public.search(q text) returns setof notes
language plpgsql security definer set search_path = '' as $$
begin
  return query execute format('select * from public.notes where body like %L', '%' || q || '%');
end;
$$;
`;
  assert.deepEqual(scan({ 'supabase/config.toml': '', 'supabase/migrations/001.sql': fixed }), []);
});

test('secret keys of each kind in browser code are named by kind, never copied', () => {
  // Built at run time so the repository never holds a key-shaped string.
  const keys = { 'stripe.js': ['rk', 'live', 'R'.repeat(24)].join('_'), 'supa.js': `sb_secret_${'S'.repeat(24)}`, 'ai.js': `sk-proj-${'A'.repeat(40)}` };
  const files = { 'package.json': '{"dependencies":{"react":"19.0.0"}}' };
  for (const [name, key] of Object.entries(keys)) files[`src/${name}`] = `export const k = '${key}';\n`;
  const found = scan(files);
  assert.deepEqual(found, [
    "critical: AI provider key in code that reaches the browser @ src/ai.js:1",
    "critical: Stripe live secret key in code that reaches the browser @ src/stripe.js:1",
    "critical: Supabase secret key in code that reaches the browser @ src/supa.js:1",
  ]);
  for (const key of Object.values(keys)) assert.ok(!found.join('\n').includes(key));
});

test('a workflow that runs pull request code with secrets', () => {
  const workflow = (trigger) => `on:\n  ${trigger}:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: npm ci && npm test\n`;
  assert.deepEqual(scan({ '.github/workflows/test.yml': workflow('pull_request_target') }), ['critical: Workflow runs code from pull requests with your secrets @ .github/workflows/test.yml:2']);
  assert.deepEqual(scan({ '.github/workflows/test.yml': workflow('pull_request') }), []);
});

test('the published folder: the repository root as the website, and source maps switched on', () => {
  const root = { 'index.html': '<h1>me</h1>', '.git/HEAD': 'ref: refs/heads/main\n' };
  assert.deepEqual(scan(root), ['info: The repository root is the website @ index.html']);
  assert.deepEqual(scan({ 'package.json': '{"scripts":{"build":"vite build"},"dependencies":{"vite":"7.0.0"}}', 'vite.config.ts': "export default { build: { sourcemap: true } };\n" }),
    ['low: Source maps published with the production build @ vite.config.ts:1']);
  assert.deepEqual(scan({ 'package.json': '{"scripts":{"build":"vite build"},"dependencies":{"vite":"7.0.0"}}', 'vite.config.ts': "export default { build: { sourcemap: 'hidden' } };\n" }), []);
});

test('uploads with a type check but no size cap, and the other way round', () => {
  const upload = (check) => `import express from 'express';\nimport multer from 'multer';\nconst app = express();\nconst upload = multer({ dest: 'uploads/'${check} });\napp.post('/avatar', requireUser, upload.single('file'), (req, res) => { db.query('update users set avatar = $1', [req.file.path]); res.end(); });\n`;
  const pkg = { 'package.json': '{"dependencies":{"express":"5.0.0","multer":"2.0.0"}}' };
  assert.deepEqual(scan({ ...pkg, 'server.js': upload(", fileFilter: (req, file, cb) => cb(null, file.mimetype === 'image/png')") }), ['medium: Uploads accept files of any size @ server.js']);
  assert.deepEqual(scan({ ...pkg, 'server.js': upload(', limits: { fileSize: 2_000_000 }') }), ['medium: Uploads accept any file type @ server.js']);
});

test('a chat bot webhook that never checks Telegram\'s secret token', () => {
  const bot = (check) => `export async function POST(req: Request) {\n${check}  const update = await req.json();\n  await db.query('insert into messages (chat, text) values ($1, $2)', [update.message.chat.id, update.message.text]);\n  return new Response('ok');\n}\n`;
  const pkg = { 'package.json': '{"dependencies":{"next":"16.0.0"}}' };
  const open = scan({ ...pkg, 'app/api/telegram/route.ts': bot('') });
  assert.ok(open.some((f) => /^high: Webhook accepts messages nobody signed @ app\/api\/telegram\/route\.ts$/.test(f)), open.join('\n'));
  const closed = scan({ ...pkg, 'app/api/telegram/route.ts': bot("  if (req.headers.get('x-telegram-bot-api-secret-token') !== process.env.TG_SECRET) return new Response(null, { status: 401 });\n") });
  assert.ok(!closed.some((f) => /nobody signed/.test(f)), closed.join('\n'));
});

// Found by the Juice Shop run.
const EXPRESS = { 'package.json': '{"dependencies":{"express":"5.1.0"}}' };
test('a mention of SSRF is not a guard against it', () => {
  const route = (guard) => `import { type Request, type Response } from 'express'\nexport function profileImageUrlUpload () {\n  return async (req: Request, res: Response) => {\n    const url = req.body.imageUrl // TODO: block SSRF\n${guard}    const response = await fetch(url)\n    res.send(await response.text())\n  }\n}\n`;
  assert.deepEqual(scan({ ...EXPRESS, 'routes/profileImageUrlUpload.ts': route('') }),
    ['high: Server fetches any address a user gives it @ routes/profileImageUrlUpload.ts:5']);
  assert.deepEqual(scan({ ...EXPRESS, 'routes/profileImageUrlUpload.ts': route("    if (isPrivate(new URL(url).hostname)) return res.status(400).end()\n") }), []);
});

test('a basket fetched by ID: the shorthand where: { id }, an owner from the session, and one the client sends', () => {
  const route = (owner) => `import { type Request, type Response } from 'express'\nexport function retrieveBasket () {\n  return async (req: Request, res: Response) => {\n    const id = req.params.id\n    const basket = await BasketModel.findOne({ where: { id${owner} } })\n    res.json(basket)\n  }\n}\n`;
  assert.deepEqual(scan({ ...EXPRESS, 'routes/basket.ts': route('') }),
    ["high: Records fetched by ID without checking whose they are @ routes/basket.ts"]);
  assert.deepEqual(scan({ ...EXPRESS, 'routes/basket.ts': route(', userId: res.locals.user.id') }), []);
  // Sequelize names the owner column UserId.
  assert.deepEqual(scan({ ...EXPRESS, 'routes/basket.ts': route(', UserId: session.user.id') }), []);
  // An owner the client sends is no owner check: anyone can send someone else's ID.
  assert.deepEqual(scan({ ...EXPRESS, 'routes/basket.ts': route(', UserId: req.body.UserId') }),
    ["high: Records fetched by ID without checking whose they are @ routes/basket.ts"]);
});
