import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { KINDS } from '../skills/security-spidey/scripts/lib/project.mjs';
import { renderMarkdown } from '../skills/security-spidey/scripts/lib/report.mjs';

const skillDir = fileURLToPath(new URL('../skills/security-spidey/', import.meta.url));
const skill = readFileSync(join(skillDir, 'SKILL.md'), 'utf8');
const named = [...skill.matchAll(/`references\/([\w.-]+\.md)`/g)].map((m) => m[1]);

test('every kind has a reference file, and SKILL.md routes to it next to its --kind name', () => {
  for (const [kind, def] of Object.entries(KINDS)) {
    assert.ok(existsSync(join(skillDir, 'references', def.reference)), `${def.reference} missing for ${kind}`);
    const row = skill.split('\n').find((line) => line.includes(`\`references/${def.reference}\``) && new RegExp(`\\b${kind}\\b`).test(line));
    assert.ok(row, `SKILL.md has no table row naming ${kind} with references/${def.reference}`);
  }
});

test('every reference SKILL.md names exists, and every reference file is reachable from SKILL.md', () => {
  for (const file of named) assert.ok(existsSync(join(skillDir, 'references', file)), `SKILL.md names missing ${file}`);
  const linked = new Set(named);
  for (const ref of Object.values(KINDS)) linked.add(ref.reference);
  for (const file of readdirSync(join(skillDir, 'references'))) {
    const mentioned = linked.has(file) || [...linked].some((f) => readFileSync(join(skillDir, 'references', f), 'utf8').includes(file));
    assert.ok(mentioned, `${file} is not reachable from SKILL.md`);
  }
});

test('the report names each kind by the key SKILL.md routes on', () => {
  const md = renderMarkdown({ when: 'now', checks: [], findings: [], endpoints: [], kinds: [{ kind: 'hosted-db', label: 'an app on a hosted database', evidence: ['firebase in dependencies'] }] });
  assert.match(md, /\[`hosted-db`\]/);
});

test('SKILL.md stays short', () => {
  assert.ok(skill.split('\n').length <= 130, `SKILL.md has ${skill.split('\n').length} lines`);
});
