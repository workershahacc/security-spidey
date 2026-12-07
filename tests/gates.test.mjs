import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditGates } from '../skills/security-spidey/scripts/lib/gates.mjs';

const audit = (name) => auditGates(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)));
const on = (result, file) => result.findings.filter((f) => f.where === file).map((f) => `${f.severity}: ${f.title}`).sort();

test('flags every way the leaky signup lets a bot through', () => {
  assert.deepEqual(on(audit('leaky'), 'functions/api/join.js'), [
    'high: Bot check runs only on some requests',
    'medium: Bot check has a missing-secret branch',
    'medium: Second body format on a bot-checked endpoint',
    'medium: Writes directly while the bot check lives in a helper',
  ]);
});

test('an ungated write that emails a caller-chosen address is critical; a rate limit alone is high', () => {
  const result = audit('leaky');
  assert.deepEqual(on(result, 'functions/api/comment.js'), ['critical: Public request with no bot check, login or signed token']);
  assert.deepEqual(on(result, 'functions/api/count.js'), ['high: Public request with no bot check, login or signed token']);
});

test('an imported module does not lend its login check to an endpoint that never calls it', () => {
  const result = audit('leaky');
  assert.deepEqual(on(result, 'functions/api/note.js'), ['critical: Public request with no bot check, login or signed token']);
  assert.equal(result.endpoints.find((e) => e.file === 'functions/api/note.js').login, false);
});

test('a GET-only route is not treated as a public write', () => {
  assert.ok(!audit('leaky').endpoints.some((e) => e.file === 'functions/api/list.js'));
});

test('a signup checked on every request, and an admin route behind a token, are not flagged', () => {
  const result = audit('guarded');
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.endpoints.map((e) => e.file).sort(), ['functions/api/admin.js', 'functions/api/join.js']);
});

test('a widget with no server-side verification is critical', () => {
  assert.ok(audit('widget-only').findings.some((f) => f.severity === 'critical' && f.title.startsWith('Bot widget shown')));
});

const OPEN = 'Public request with no bot check, login or signed token';
const BY_HAND = 'No bot check: confirm every branch refuses strangers';

test('Supabase functions started with serve() are endpoints', () => {
  const result = audit('hosted-db');
  assert.deepEqual(on(result, 'supabase/functions/save/index.ts'), [`critical: ${OPEN}`]);
});

test('a login on one branch does not clear a function that sends email', () => {
  assert.deepEqual(on(audit('hosted-db'), 'supabase/functions/notify/index.ts'), [`medium: ${BY_HAND}`]);
});

test('database rules and functions that strangers can write through are found', () => {
  const sql = audit('hosted-db').findings.filter((f) => f.where.startsWith('supabase/migrations/'));
  assert.deepEqual(sql.map((f) => `${f.severity}: ${f.title} (${f.where.split(': ')[1]})`).sort(), [
    'critical: Table without row-level security (forgotten)',
    'high: Anyone can write through a database function (leave_message)',
    'high: Database rule lets anyone write rows (notes, "service can write")',
  ]);
});

test('sign-in email without a CAPTCHA is found, with or without a handler to read', () => {
  assert.deepEqual(on(audit('hosted-db'), 'src/join.js'), ['high: Sign-in email can be requested without a CAPTCHA']);
  const library = audit('auth-library');
  assert.deepEqual(on(library, 'lib/auth.ts'), ['critical: Sign-up emails any address and has no CAPTCHA']);
  assert.ok(library.endpoints.some((e) => e.file === 'app/api/auth/[...all]/route.ts'));
});

test('a named login helper lowers a finding to a hand check; an Origin check does not', () => {
  const result = audit('named-guard');
  assert.deepEqual(on(result, 'functions/api/save.js'), [`medium: ${BY_HAND}`]);
  assert.deepEqual(on(result, 'functions/api/origin-only.js'), [`critical: ${OPEN}`]);
  assert.deepEqual(on(result, 'functions/api/cron.js'), [`medium: ${BY_HAND}`]);
});

test('each server action is its own public request, and type files are ignored', () => {
  const result = audit('named-guard');
  assert.deepEqual(on(result, 'app/actions.ts#rename'), [`medium: ${BY_HAND}`]);
  assert.deepEqual(on(result, 'app/actions.ts#leaveNote'), [`critical: ${OPEN}`]);
  assert.ok(!result.findings.some((f) => f.where.includes('env.d.ts')));
});

test('Express routes are found, and a missing Helmet is reported', () => {
  const result = audit('express-app');
  assert.ok(result.platforms.includes('express'));
  assert.deepEqual(on(result, 'server.js'), ['critical: Public request with no bot check, login or signed token']);
  assert.ok(result.findings.some((f) => f.title === 'Express app without Helmet'));
});
