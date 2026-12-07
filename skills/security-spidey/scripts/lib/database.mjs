// With a hosted database (Supabase) the browser, or a bot, talks to the database directly using a
// public key. So row rules and public functions are endpoints too, and they live in the SQL.
const NAME = String.raw`(?:"?public"?\.)?"?(\w+)"?`;
const WRITES = /\binsert\s+into\b|\bupdate\s+(?:"?public"?\.)?"?\w+"?\s+set\b|\bdelete\s+from\b/i;
const FUNCTION = new RegExp(String.raw`create\s+(?:or\s+replace\s+)?function\s+${NAME}\s*\(([^$]*)(\$\w*\$)([\s\S]*?)\3([^;]*);`, 'gi');
const POLICY = new RegExp(String.raw`(create|drop)\s+policy\s+(?:if\s+exists\s+)?("[^"]*"|\w+)\s+on\s+${NAME}([^;]*);`, 'gi');
const TABLE = new RegExp(String.raw`create\s+table\s+(?:if\s+not\s+exists\s+)?${NAME}\s*\(`, 'gi');
const RLS = new RegExp(String.raw`alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}\s+enable\s+row\s+level\s+security`, 'gi');
const REVOKES_EVERY_FUNCTION = /revoke\s+(?:execute|all(?:\s+privileges)?)\s+on\s+(?:all\s+functions\s+in\s+schema\s+public|function\s+%s)/i;

const withoutComments = (sql) => sql.replace(/\/\*[\s\S]*?\*\//g, '').replace(/--[^\n]*/g, '');

/** True when the policy lets someone with no account insert, change or delete rows. */
function openToStrangers(clauses) {
  const [head] = clauses.split(/\busing\b|\bwith\s+check\b/i);
  const command = head.match(/\bfor\s+(select|insert|update|delete|all)\b/i)?.[1].toLowerCase() ?? 'all';
  const roles = head.match(/\bto\s+([\w\s,"]+)/i)?.[1];
  if (command === 'select' || (roles && !/\b(?:anon|public)\b/i.test(roles))) return false;
  return /with\s+check\s*\(\s*true\s*\)/i.test(clauses) || (command !== 'insert' && /\busing\s*\(\s*true\s*\)/i.test(clauses));
}

/** files: [{ name, text }]. Files are read in path order, so a later drop or redefinition wins. */
export function auditSql(files) {
  const sources = [...files].sort((a, b) => a.name.localeCompare(b.name)).map((f) => ({ name: f.name, text: withoutComments(f.text) }));
  if (!sources.some((f) => /(?:^|\/)supabase\//.test(f.name) || /\bauth\.(?:uid|users)\b/i.test(f.text))) return [];
  const all = sources.map((f) => f.text).join('\n');

  const tables = new Map();
  const policies = new Map();
  const functions = new Map();
  for (const { name: file, text } of sources) {
    for (const [, table] of text.matchAll(TABLE)) tables.set(table.toLowerCase(), file);
    for (const [, verb, policy, table, clauses] of text.matchAll(POLICY)) {
      const key = `${table.toLowerCase()} ${policy}`;
      if (verb.toLowerCase() === 'create' && openToStrangers(clauses)) policies.set(key, { file, table, policy });
      else policies.delete(key);
    }
    for (const [, fn, header, , body, tail] of text.matchAll(FUNCTION)) functions.set(fn.toLowerCase(), { file, fn, header, body, tail });
  }

  const findings = [];
  const add = (severity, title, where, detail, fix) => findings.push({ tool: 'bot-gate', severity, title, where, detail, fix, sheet: 'bots' });

  const secured = new Set([...all.matchAll(RLS)].map(([, table]) => table.toLowerCase()));
  if (!/format\([^)]*enable\s+row\s+level\s+security/i.test(all)) {
    for (const [table, file] of tables) {
      if (!secured.has(table)) add('critical', 'Table without row-level security', `${file}: ${table}`, 'Anyone holding the public key can read and write every row of this table.', 'alter table ... enable row level security, then add only the rules the app needs.');
    }
  }

  for (const { file, table, policy } of policies.values()) {
    add('high', 'Database rule lets anyone write rows', `${file}: ${table}, ${policy}`, 'The rule names no signed-in role and always says yes, so a script with the public key can write without using your site. A server using the service key does not need such a rule.', 'Drop the rule, or limit it with "to authenticated" and a check on auth.uid().');
  }

  const revokedByDefault = REVOKES_EVERY_FUNCTION.test(all);
  for (const { file, fn, header, body, tail } of functions.values()) {
    if (!/security\s+definer/i.test(header + tail) || /returns\s+trigger/i.test(header) || !WRITES.test(body)) continue;
    const about = (verb, role) => new RegExp(String.raw`${verb}\s+[^;]*?on\s+function\s+(?:"?public"?\.)?"?${fn}"?\s*\([^;]*?\b(?:to|from)\b[^;]*\b(?:${role})\b`, 'i').test(all);
    if (about('grant', 'anon|public')) {
      add('high', 'Anyone can write through a database function', `${file}: ${fn}`, 'The function is granted to visitors with no account and writes with full rights. A script can call it directly, so limits inside it are the only brake.', 'Verify a bot token in a server function and call this from there with the service key, then revoke it from anon.');
    } else if (!revokedByDefault && !about('revoke', 'anon') && !/auth\.(?:uid|jwt|role)\s*\(/i.test(body)) {
      add('medium', 'Database function may be callable by anyone', `${file}: ${fn}`, 'It writes with full rights, never asks who is calling, and nothing here takes it away from visitors.', 'revoke execute from public and anon, or check auth.uid() first.');
    }
  }
  return findings;
}
