// Apps on a hosted database, where the browser talks to the database directly: Firebase rules, the
// Supabase checks beyond the bot-gate audit (ideas from supabase/splinter, rebuilt to read migration
// files), and secret keys that end up in the browser bundle.
import { at, finding, isBrowserFile } from './common.mjs';

const withoutComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, ' ')).replace(/(^|[^:])\/\/[^\n]*/g, (c, p) => p + ' '.repeat(c.length - p.length));
const sqlWithoutComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, ' ')).replace(/--[^\n]*/g, (c) => ' '.repeat(c.length));

function firestoreRules(file, add) {
  const text = withoutComments(file.text);
  for (const m of text.matchAll(/allow\s+([\w\s,]+?)\s*(?::\s*if\s+([^;]+))?;/g)) {
    const ops = m[1].split(/[\s,]+/).filter(Boolean);
    const condition = (m[2] ?? 'true').trim();
    const writes = ops.some((o) => /write|create|update|delete/.test(o));
    const before = text.slice(0, m.index);
    const path = [...before.matchAll(/match\s+(\/[^\s{]+)\s*\{/g)].pop()?.[1] ?? '';
    const everything = /=\*\*\}/.test(path);
    const where = at(file, text, m.index);
    if (/request\.time\s*<\s*timestamp\.date\s*\(/.test(condition)) {
      add({ severity: 'critical', title: 'Firebase rules still in test mode', where, impact: 'Until the date in the rule, anyone on the internet can read and overwrite all of this data with your public config. After it, your app stops working.', fix: "Replace the test-mode rule with rules per collection that check request.auth.uid against the document's owner.", verify: 'Run the rules unit tests (@firebase/rules-unit-testing) with a signed-out and a different-user client: writes must fail.', sheet: 'access' });
    } else if (condition === 'true') {
      if (writes) add({ severity: 'critical', title: 'Firebase rule lets anyone write', where, impact: `Anyone with your public Firebase config can create, change or delete ${everything ? 'every document' : `documents under ${path}`} without using your app.`, fix: 'Require request.auth != null and an owner check (request.auth.uid == resource.data.owner) for writes.', sheet: 'access' });
      else add({ severity: everything ? 'high' : 'low', title: everything ? 'Firebase rule lets anyone read everything' : 'Firebase rule lets anyone read this collection', where, impact: everything ? 'Every document in the database, including private ones, can be downloaded by anyone.' : `Everything under ${path} is public. Fine only if it is meant to be.`, fix: 'Limit reads to the collections that are public, and to the owner for the rest.', sheet: 'access' });
    } else if (/^request\.auth\s*!=\s*null$|^request\.auth\.uid\s*!=\s*null$/.test(condition)) {
      add({ severity: writes ? 'high' : 'medium', title: writes ? "Any signed-in user can change anyone's data" : "Any signed-in user can read everyone's data", where, impact: `Signing up is free, so "signed in" is not a lock: any account can ${writes ? 'edit or delete' : 'read'} ${everything ? 'every document' : `every document under ${path}`}.`, fix: "Compare request.auth.uid with the document's owner field.", sheet: 'access' });
    }
  }
}

function realtimeRules(file, add) {
  for (const m of file.text.matchAll(/"\.(read|write)"\s*:\s*(true|"true"|"auth\s*!==?\s*null"|"auth\.uid\s*!==?\s*null")/g)) {
    const write = m[1] === 'write';
    const open = /true/.test(m[2]);
    add({ severity: write ? (open ? 'critical' : 'high') : open ? 'high' : 'medium', title: `Realtime Database rule lets ${open ? 'anyone' : 'any signed-in user'} ${m[1]}`, where: at(file, file.text, m.index), impact: `${open ? 'Anyone with your public config' : 'Any account (sign-up is free)'} can ${write ? 'overwrite' : 'download'} this part of the database, and child rules cannot take that back.`, fix: 'Use rules that compare auth.uid with the owner of each record ($uid === auth.uid).', sheet: 'access' });
  }
}

function supabaseSql(files, add) {
  const sql = files.map((f) => ({ file: f, text: sqlWithoutComments(f.text) }));
  const all = sql.map((s) => s.text).join('\n');
  const invoker = new Set([...all.matchAll(/alter\s+view\s+(?:if\s+exists\s+)?(?:"?public"?\.)?"?(\w+)"?\s+set\s*\(\s*security_invoker/gi)].map((m) => m[1].toLowerCase()));
  for (const { file, text } of sql) {
    for (const m of text.matchAll(/create\s+(?:or\s+replace\s+)?view\s+(?:"?public"?\.)?"?(\w+)"?\s*(with\s*\([^)]*\))?\s+as\b/gi)) {
      if (/security_invoker\s*=\s*(?:true|on)/i.test(m[2] ?? '') || invoker.has(m[1].toLowerCase())) continue;
      add({ severity: 'high', title: 'View skips your row-level rules', where: `${file.name}: ${m[1]}`, impact: 'A view runs with its creator\'s rights, so anyone with the public key may read every row behind it, whatever your table rules say.', fix: `alter view ${m[1]} set (security_invoker = true); (Supabase lint 0010), or move it out of the public schema.`, sheet: 'database' });
    }
    for (const m of text.matchAll(/create\s+policy[^;]*?(?:user_metadata|raw_user_meta_data)[^;]*;/gi)) {
      add({ severity: 'high', title: 'Database rule trusts data users can edit', where: at(file, file.text, m.index), impact: 'Users can change their own user_metadata, so a rule that reads it (for example a role there) can be granted by the user to themselves.', fix: 'Keep roles in a table users cannot write, or in app_metadata, which only the server can set (Supabase lint 0015).', sheet: 'access' });
    }
    for (const m of text.matchAll(/insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*\(([^)]*)\)/gi)) {
      const cols = m[1].split(',').map((c) => c.trim().replace(/"/g, ''));
      const vals = m[2].split(',').map((v) => v.trim());
      const name = vals[cols.indexOf('name')] ?? vals[cols.indexOf('id')] ?? '';
      if (/^true$/i.test(vals[cols.indexOf('public')] ?? '')) add({ severity: 'medium', title: 'Public storage bucket', where: `${file.name}: ${name.replace(/'/g, '')}`, impact: 'Anyone with a file\'s address can download it, for ever. Fine for avatars you meant to show; not for documents, IDs or private photos.', fix: 'Make the bucket private and hand out signed URLs that expire.', sheet: 'uploads' });
    }
    // SQL text glued together from pieces ('...' || arg, or format() with %s) is open to injection;
    // format() with %I / %L quotes its arguments, so concatenation inside those arguments is safe.
    const LITERAL = String.raw`'(?:[^']|'')*'`;
    const glued = new RegExp(String.raw`^\s*(?:${LITERAL}\s*\|\||\w+\s*\|\||format\s*\(\s*'(?:[^']|'')*%s)`, 'i');
    const buildsSql = (body) => [...body.matchAll(/\bexecute\s+([^;]+)/gi)].some(([, sql]) => {
      if (glued.test(sql)) return true;
      const variable = sql.match(/^\s*(\w+)\s*(?:using\b|$)/i)?.[1];
      return Boolean(variable) && [...body.matchAll(new RegExp(String.raw`\b${variable}\s*:=\s*([^;]+)`, 'gi'))].some(([, value]) => glued.test(value));
    });
    for (const m of text.matchAll(/create\s+(?:or\s+replace\s+)?function\s+(?:"?public"?\.)?"?(\w+)"?\s*\(([^)]*)\)([^$]*)(\$\w*\$)([\s\S]*?)\4([^;]*);/gi)) {
      const [, fn, args, head, , body, tail] = m;
      if (!/security\s+definer/i.test(head + tail)) continue;
      if (args.trim() && buildsSql(body)) {
        add({ severity: 'high', title: 'Database function runs SQL built from its arguments', where: `${file.name}: ${fn}`, impact: 'If visitors can call it, they can make it run any SQL with full rights (Supabase lints 0031 and 0032).', fix: 'Use format() with %I / %L and EXECUTE ... USING, or drop the dynamic SQL; revoke execute from anon.', sheet: 'injection' });
      }
      if (!/set\s+search_path/i.test(head + tail)) {
        add({ severity: 'low', title: 'Database function with full rights has no fixed search_path', where: `${file.name}: ${fn}`, impact: 'Someone able to create objects in another schema could get their own code run with this function\'s rights (Supabase lint 0011).', fix: `Add "set search_path = ''" and schema-qualify the tables it uses.`, sheet: 'database' });
      }
    }
  }
  // A user may update their own row, and that row holds their role or plan.
  const sensitive = new Map();
  for (const m of all.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?(\w+)"?\s*\(([\s\S]*?)\);/gi)) {
    const cols = [...m[2].matchAll(/^\s*"?(role|is_?admin|admin|plan|tier|credits|balance|is_?verified|verified|subscription\w*)"?\s+\w/gim)].map((c) => c[1]);
    if (cols.length) sensitive.set(m[1].toLowerCase(), cols);
  }
  for (const { file, text } of sql) {
    for (const m of text.matchAll(/create\s+policy\s+("[^"]*"|\w+)\s+on\s+(?:"?public"?\.)?"?(\w+)"?([^;]*);/gi)) {
      const cols = sensitive.get(m[2].toLowerCase());
      if (!cols || !/\bfor\s+(?:update|all)\b/i.test(m[3]) || /with\s+check\s*\([^;]*(?:role|is_?admin|plan|tier|credits|balance|verified)/i.test(m[3])) continue;
      if (new RegExp(String.raw`revoke\s+update[^;]*on\s+(?:table\s+)?(?:"?public"?\.)?"?${m[2]}"?|grant\s+update\s*\(`, 'i').test(all)) continue;
      add({ severity: 'high', title: 'Users can edit their own role or plan', where: at(file, file.text, m.index), impact: `This rule lets a user update their row in ${m[2]}, and that row has ${cols.join(', ')}. With the public key they can set it to whatever they like.`, fix: `Move ${cols.join(', ')} to a table users cannot write, or grant update only on the safe columns: revoke update on ${m[2]} from authenticated; grant update (name, bio) on ${m[2]} to authenticated;`, sheet: 'mass' });
    }
  }
}

// Variables that bundlers copy into browser code, by prefix, with a name that says "secret".
const PUBLIC_PREFIX = /\b((?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|STORYBOOK)_\w*?(?:SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|SK_LIVE|PASSWORD|OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|RESEND|SENDGRID|POSTMARK|MAILGUN|TWILIO_AUTH|AUTH_TOKEN|ADMIN_KEY|RAZORPAY_KEY_SECRET|DATABASE_URL|DB_URL)\w*)/;
const SECRET_LITERAL = /\b(sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|sb_secret_[0-9A-Za-z_-]{16,}|sk-(?:proj-|ant-(?:api\d+-)?)?[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/;
const isServiceRole = (jwt) => {
  try {
    return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8')).role === 'service_role';
  } catch {
    return false;
  }
};

function browserSecrets(project, add) {
  for (const file of project.files) {
    if (!file.text) continue;
    const isEnv = /(?:^|\/)\.env[\w.-]*$/.test(file.name);
    const pub = file.text.match(PUBLIC_PREFIX);
    if (pub && (isEnv || /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?)$/.test(file.name)) && !/(?:ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY)/.test(pub[1])) {
      add({ severity: 'critical', title: 'Secret key sent to every visitor\'s browser', where: `${at(file, file.text, pub.index)} (${pub[1]})`, impact: 'Variables with this prefix are copied into the JavaScript every visitor downloads. Anyone can open it and use the key as you.', fix: `Rename it without the public prefix, use it only in server code, and replace (rotate) the key, since every past build already published it.`, verify: 'Build the site and search the output for the key name and its first characters: neither may appear.', sheet: 'secrets', confidence: 'seen' });
    }
    if (!file.deployed || !isBrowserFile(file) || isEnv) continue;
    const lit = file.text.match(SECRET_LITERAL);
    if (lit && (!lit[1].startsWith('eyJ') || isServiceRole(lit[1]))) {
      const kind = lit[1].startsWith('eyJ') ? 'Supabase service_role key' : lit[1].startsWith('sb_secret_') ? 'Supabase secret key' : /^[sr]k_live_/.test(lit[1]) ? 'Stripe live secret key' : 'AI provider key';
      add({ severity: 'critical', title: `${kind} in code that reaches the browser`, where: at(file, file.text, lit.index), impact: kind.startsWith('Supabase') ? 'This key ignores every row rule: anyone who opens your site\'s JavaScript can read, change and delete all data.' : 'Anyone who opens your site\'s JavaScript can spend on your account as you.', fix: 'Move the call to server code, keep the key in a server-side secret, and replace (rotate) the key now: every visitor so far could have copied it.', verify: 'Confirm the old key is refused by the provider, and that the built site no longer contains it.', sheet: 'secrets', confidence: 'seen' });
    }
    const admin = file.text.match(/createClient\s*\([^)]*?(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|serviceRole)\w*/);
    if (admin) {
      add({ severity: 'critical', title: 'Supabase admin client created in browser code', where: at(file, file.text, admin.index), impact: 'If this file is bundled for the browser, the service key goes with it, and that key ignores every row rule.', fix: 'Create the service-role client only in server code (API routes, edge functions), never in a file that a page imports.', sheet: 'secrets' });
    }
  }
}

export function auditHosted(project) {
  const findings = [];
  const add = (f) => findings.push(finding(f));
  for (const file of project.files) {
    if (!file.text) continue;
    if (/\.rules$/.test(file.name) && /rules_version|service\s+(?:cloud\.firestore|firebase\.storage)/.test(file.text)) firestoreRules(file, add);
    if (/(?:^|\/)(?:database\.rules\.json|[\w.-]*rules\.json)$/.test(file.name) && /"rules"\s*:/.test(file.text)) realtimeRules(file, add);
  }
  const sql = project.files.filter((f) => f.deployed && f.name.endsWith('.sql') && f.text).sort((a, b) => a.name.localeCompare(b.name));
  if (sql.some((f) => /(?:^|\/)supabase\//.test(f.name) || /\bauth\.(?:uid|users)\b|storage\.buckets/i.test(f.text))) supabaseSql(sql, add);
  browserSecrets(project, add);
  return findings;
}
