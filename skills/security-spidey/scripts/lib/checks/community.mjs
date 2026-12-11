// Sites where people post, upload and sign in: scripts in content, other people's records, roles,
// uploads, link previews, cookies and password guessing.
import { SIGNALS } from '../gates.mjs';
import { at, codeFiles, finding, fromRequest, HANDLER, isServerFile, MODEL_CALL, requestNames } from './common.mjs';

const SANITIZED = /DOMPurify\.sanitize|sanitize(?:Html)?\s*\(|sanitizeHtml|xss\s*\(|escapeHtml|he\.encode|rehype-sanitize|rehypeSanitize/;
// Places where text becomes HTML. Each is followed by the expression that is inserted.
const SINKS = [
  ['dangerouslySetInnerHTML', /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}/g],
  ['innerHTML', /\.(?:innerHTML|outerHTML)\s*\+?=\s*([^;\n]+)/g],
  ['insertAdjacentHTML', /\.insertAdjacentHTML\s*\(\s*['"][\w-]+['"]\s*,\s*([^;\n]+)\)/g],
  ['document.write', /\bdocument\.write(?:ln)?\s*\(([^;\n]+)\)/g],
  ['v-html', /\bv-html\s*=\s*"([^"]+)"/g],
  ['{@html}', /\{@html\s+([^}]+)\}/g],
  ['|safe', /\{\{\s*([^}|]+)\|\s*safe\s*\}\}/g],
  ['unescaped template', /<%-\s*([^%]+)%>|\{\{\{\s*([^}]+)\}\}\}|\bset:html\s*=\s*\{([^}]+)\}/g],
];
const LITERAL = /^\s*(?:`[^`$]*`|'[^']*'|"[^"]*"|\d+|null|''|"")\s*$/;
const MODEL_OUTPUT = /\bchoices\s*\[\s*0\s*\]|\.output_text\b|\bcompletion\b|\bresponse\.text\s*\(|\bgenerateText\b|\bstreamText\b|\buseChat\b|\bmessages?\.content\b|\bcontent\[0\]\.text|\bllm\w*|\bai(?:Reply|Response|Answer|Output|Text)\b|\b(?:answer|reply)Html\b/i;

export function auditCommunity(project, gates) {
  const findings = [];
  const add = (f) => findings.push(finding(f));

  for (const file of codeFiles(project).concat(project.files.filter((f) => f.deployed && /\.(?:html?|liquid|ejs|hbs|njk|jinja2?|j2)$/.test(f.name) && f.text))) {
    const text = file.text;

    // User or model text inserted as HTML.
    for (const [sink, re] of SINKS) {
      for (const m of text.matchAll(re)) {
        const expr = m.slice(1).find(Boolean) ?? '';
        if (LITERAL.test(expr) || SANITIZED.test(expr)) continue;
        const model = MODEL_OUTPUT.test(expr) || (MODEL_CALL.test(text) && /\b(?:answer|reply|result|output|response|text|message)\b/i.test(expr));
        add({
          severity: model ? 'high' : 'medium',
          title: model ? 'AI output shown as HTML' : 'Text shown as HTML without cleaning',
          where: at(file, text, m.index),
          impact: model
            ? "Instructions hidden in a page, document or message the model reads can make it write a script tag, which then runs in your visitor's browser as them."
            : `If this value can contain anything a user typed (a post, a name, a bio), they can put a script in it that runs for everyone who views it and acts as them.`,
          detail: `${sink} with \`${expr.trim().slice(0, 60)}\`.`,
          fix: 'Show it as text, or clean it with DOMPurify (browser) or sanitize-html (server) right where it is inserted.',
          verify: 'Save the text <img src=x onerror=alert(1)> in a local copy: it must show as text, with no alert.',
          sheet: 'xss',
        });
        break; // one finding per sink type per file is enough to send someone there
      }
    }

    if (!isServerFile(file) && !HANDLER.test(text)) continue;
    const names = requestNames(text);

    // Updating a record with everything the client sent, or with a role it chose.
    const role = text.match(new RegExp(String.raw`\b(?:role|is_?admin|isAdmin|is_?staff|plan|tier|credits|balance|verified|is_?verified)\s*:\s*${fromRequest(names, 'role|is_?admin|isAdmin|is_?staff|plan|tier|credits|balance|verified|is_?verified')}`, 'i'));
    if (role) {
      add({ severity: 'high', title: 'A user can set their own role, plan or balance', where: at(file, text, role.index), impact: 'Anyone can make themselves an admin, give themselves a paid plan or add credit by editing one request.', fix: 'Never take role, plan, credit or verified flags from the request. Set them only in server code that checks who is allowed to.', verify: 'Send the request with role set to admin from a normal account: the role must not change.', sheet: 'mass' });
    }
    const spread = text.match(/\.(?:update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|upsert|create|insert|insertOne|save)\s*\([^;]{0,200}?\.\.\.\s*(?:req\.body|request\.body|body|payload|input|updates|changes|values)\b|\.(?:update|updateOne|insert|insertOne|create|save)\s*\(\s*(?:req\.body|request\.body)\s*[,)]|Object\.assign\s*\(\s*[\w$.]+\s*,\s*(?:req\.body|body|payload)\s*\)/);
    if (spread) {
      add({ severity: 'medium', title: 'Record updated with whatever the client sent', where: at(file, text, spread.index), impact: 'Fields you never meant to be editable (role, owner, price, verified) can be set by adding them to the request.', fix: 'Copy only the fields a user may change, by name, or validate the body against a schema that lists them (zod, ajv).', sheet: 'mass' });
    }

    // Link previews and "import from URL": the server fetches an address the user chose.
    const urlNames = fromRequest(names, 'url|link|href|uri|target|src|image|imageUrl|image_url|avatar|avatarUrl|callback|callbackUrl|webhook|webhookUrl|feed|site|website');
    const ssrf = text.match(new RegExp(String.raw`\b(?:fetch|axios(?:\.(?:get|post|request))?|got(?:\.get)?|request|http\.get|https\.get|ky(?:\.get)?|needle|superagent\.get|requests\.get|httpx\.get|urlopen)\s*\(\s*(?:new\s+URL\(\s*)?${urlNames}`));
    // A guard is code: a filtering package or a call such as ssrfFilter(url). A comment or a flag named after SSRF is not.
    if (ssrf && !/request-filtering-agent|ssrf-req-filter|\b\w*ssrf\w*\s*\(|isPrivate|private\s*ip|allowed_?hosts|ALLOWED_HOSTS|allowlist|hostname\s*(?:===|!==|\)\s*\.includes)|\.endsWith\(\s*['"]\./i.test(text)) {
      add({ severity: 'high', title: 'Server fetches any address a user gives it', where: at(file, text, ssrf.index), impact: 'A user can point it at addresses only your server can reach (cloud metadata with its keys, admin panels, databases) and read the answer through your preview.', fix: 'Allow only http(s) to public addresses: resolve the host, refuse private, loopback and link-local ranges, and do not follow redirects blindly (request-filtering-agent does this for Node).', verify: 'Ask it to fetch http://169.254.169.254/ and http://localhost/ on a local copy: both must be refused.', sheet: 'ssrf' });
    }

    // Uploads: what type, how big, and what stays inside the file.
    if (/\bmulter\s*\(|\bformidable\s*\(|\bbusboy\b|\bBusboy\s*\(|formData\(\)[\s\S]{0,200}?\.get\(\s*['"][\w-]*(?:file|image|photo|avatar|upload)[\w-]*['"]|req\.files?\b|\.storage\s*\.from\([^)]*\)\s*\.upload\s*\(|\bput(?:Object)?\s*\(\s*\{[^}]*Body\s*:/i.test(text)) {
      const typed = /mimetype|mime_?type|file-type|fileTypeFrom|\.type\s*(?:===|!==|\.startsWith|\.includes|\))|content-?type|allowed_?(?:types|ext)|accept\s*[:=]|fileFilter|\.(?:png|jpe?g|webp)['"]?\s*[\],|]/i.test(text);
      const sized = /limits\s*:|fileSize|maxFileSize|max_?size|\.size\s*[<>]|MAX_\w*(?:SIZE|BYTES)/i.test(text);
      if (!typed || !sized) {
        add({ severity: 'medium', title: `Uploads accept ${!typed && !sized ? 'any type and any size' : !typed ? 'any file type' : 'files of any size'}`, where: file.name, impact: 'Someone can upload an HTML or SVG file that runs scripts when opened from your domain, or huge files that fill your storage and bill.', fix: 'Check the real file type from its first bytes (file-type), allow only the types you need, cap the size, and serve uploads from a separate domain or with Content-Disposition: attachment.', sheet: 'uploads' });
      }
    }
    const exif = text.match(/\.(?:keepMetadata|withMetadata|keepExif)\s*\(/);
    if (exif) {
      add({ severity: 'medium', title: 'Uploaded photos keep their location data', where: at(file, text, exif.index), impact: "Phone photos carry GPS coordinates. Keeping them publishes where your users live.", fix: 'Drop the keepMetadata / withMetadata call: sharp strips metadata by default.', sheet: 'uploads' });
    }

    // Session cookies without their protective flags.
    for (const m of text.matchAll(/\b(?:res\.cookie|cookies\(\)\.set|cookies\.set|setCookie|response\.set_cookie|reply\.setCookie)\s*\(\s*['"]([\w.-]*(?:sess|token|auth|sid|jwt|login|user)[\w.-]*)['"]([^;]{0,400})/gi)) {
      const options = m[2];
      const missing = [!/httpOnly\s*:\s*true|httponly\s*=\s*True/i.test(options) && 'HttpOnly', !/secure\s*:\s*(?:true|process|isProd|prod|!dev)|secure\s*=\s*True/i.test(options) && 'Secure', !/sameSite|samesite/i.test(options) && 'SameSite'].filter(Boolean);
      if (missing.length) {
        add({ severity: 'medium', title: 'Sign-in cookie set without protective flags', where: at(file, text, m.index), impact: `Without ${missing.join(', ')}, a script injected into a page can read the cookie, it can travel over plain HTTP, or another site can make signed-in visitors take actions.`, fix: `Set ${missing.join(', ')} on cookie "${m[1]}" (HttpOnly, Secure, SameSite=Lax at least).`, sheet: 'sessions' });
      }
    }
  }

  for (const unit of gates.units) {
    const text = unit.text;
    const where = unit.where;
    const signIn = /\b(?:bcrypt\.compare|argon2\.verify|verifyPassword|checkPassword|comparePassword|signInWithPassword|check_password|passlib|password_verify)\b/.test(text);
    const reset = /forgot|reset|recover|magic|otp|verify[-_]?code|one[-_]?time/i.test(where) || /resetPasswordForEmail|sendPasswordReset|password_reset|createResetToken/i.test(text);
    if ((signIn || reset) && !SIGNALS.rateLimit.test(text) && !SIGNALS.botCheck.test(text)) {
      add({ severity: signIn ? 'high' : 'medium', title: signIn ? 'Passwords can be guessed without limit' : 'Reset or code requests have no limit', where, impact: signIn ? 'A script can try leaked passwords against every account, as fast as your server answers.' : 'A script can flood inboxes or phones with reset mails and texts, or try every short code.', fix: 'Limit attempts per account and per network (and lock out or slow down after a few failures); add a bot check after repeated failures.', sheet: signIn ? 'auth' : 'reset' });
    }
    const reveal = text.match(/(?:if\s*\(\s*!\s*(?:user|account|existing\w*)\s*\)|(?:user|account|existing\w*)\s*(?:===?|!==?)\s*null)[\s\S]{0,160}?(?:not\s+found|no\s+(?:such\s+)?(?:user|account)|does\s*n[o']?t\s+exist|is\s+not\s+registered|already\s+(?:registered|exists|in\s+use|taken)|status\s*\(\s*404|,\s*404\b)/i);
    if (reveal && /login|signin|sign-in|signup|sign-up|register|forgot|reset|password|account/i.test(where + text.slice(0, 2000))) {
      add({ severity: 'low', title: 'Reveals which emails have an account', where, impact: 'Anyone can learn whether a person uses your site, which helps targeted phishing and password guessing, and can expose who is a member of a sensitive community.', fix: 'Give the same answer whether or not the account exists ("If that address is registered, we have sent a link").', sheet: 'auth' });
    }

    // One customer reading another's records by changing an ID.
    if (/orders?|baskets?|carts?|addresse?s?|invoices?|bookings?|messages?|profiles?|users?|accounts?|documents?|files?|tickets?|payments?|subscriptions?|notes?|chats?/i.test(where)) {
      const names = requestNames(text);
      const byId = text.match(new RegExp(String.raw`(?:findUnique|findFirst|findById|findOne|findByPk|\.eq|\.match|get|where)\s*\(\s*(?:\{\s*(?:where\s*:\s*\{\s*)?(?:id\s*:\s*)?|['"]id['"]\s*,\s*)?${fromRequest(names, 'id|orderId|order_id|bookingId|userId|user_id|invoiceId|messageId|documentId|fileId')}`));
      // An owner value the client sends (req.body.userId) is not an owner check.
      const owner = /\b(?:user_?id|owner(?:_?id)?|customer_?id|author_?id|account_?id|created_by|member_?id)\b\s*[:=,](?!\s*(?:req(?:uest)?\.)?(?:body|query|params)\??\.)|session\??\.user|auth\.uid\s*\(|getUser\s*\(|currentUser|user\.id|ctx\.user|req\.user|locals\.user/i.test(text); // i: Sequelize names the column UserId
      if (byId && !owner) {
        add({ severity: SIGNALS.login.test(text) ? 'medium' : 'high', title: "Records fetched by ID without checking whose they are", where, impact: "Someone can change the number or ID in the address and read or change another customer's order, booking or messages.", fix: 'Add the owner to the lookup (where id = ? and user_id = the signed-in user), or check ownership before answering.', verify: 'Sign in as one test user and request another test user\'s record: it must answer 404 or 403.', sheet: 'idor' });
      }
    }
  }
  return findings;
}
