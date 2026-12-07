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

test('Express routes are found, and a missing Helmet is reported', () => {
  const result = audit('express-app');
  assert.ok(result.platforms.includes('express'));
  assert.deepEqual(on(result, 'server.js'), ['critical: Public request with no bot check, login or signed token']);
  assert.ok(result.findings.some((f) => f.title === 'Express app without Helmet'));
});
