// One read of a project, shared by every code check: its files, its dependencies, and what kind of
// site it looks like. Nothing in the project is run.
import { basename } from 'node:path';
import { readText, rel, walk } from './files.mjs';

const TEXT = /\.(?:[cm]?[jt]sx?|py|php|rb|go|html?|astro|svelte|vue|liquid|ejs|hbs|njk|jinja2?|j2|erb|sql|rules|json|jsonc|toml|ya?ml|env\w*|conf|txt|md|example|sample|lock)$|(?:^|\/)(?:Dockerfile|Caddyfile|Procfile|\.env[\w.-]*)$/i;
// Tests, build scripts and docs are not what visitors can reach.
export const NOT_DEPLOYED = /(?:^|\/)(?:test|tests|__tests__|__mocks__|e2e|fixtures|scripts|docs|examples)\/|\.(?:test|spec)\.\w+$|\.d\.[cm]?ts$/;
export const CODE = /\.(?:[cm]?[jt]sx?|py|php|rb|go|astro|svelte|vue)$/;

/** files: [{ name, path, text, deployed }], deps: Set of dependency names from every manifest. */
export function indexProject(root) {
  const files = [];
  const deps = new Set();
  for (const path of walk(root)) {
    const name = rel(root, path);
    if (!TEXT.test(name)) {
      files.push({ name, path, text: '', deployed: !NOT_DEPLOYED.test(name) });
      continue;
    }
    const text = readText(path);
    files.push({ name, path, text, deployed: !NOT_DEPLOYED.test(name) });
    const file = basename(name);
    if (file === 'package.json') {
      try {
        const pkg = JSON.parse(text);
        for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) for (const dep of Object.keys(pkg[key] ?? {})) deps.add(dep);
      } catch {
        // not valid JSON: its dependencies are unknown
      }
    } else if (/^requirements[\w.-]*\.txt$/.test(file)) {
      for (const line of text.split('\n')) {
        const dep = line.trim().match(/^([A-Za-z0-9_.-]+)/)?.[1];
        if (dep) deps.add(dep.toLowerCase());
      }
    } else if (file === 'pyproject.toml' || file === 'composer.json' || file === 'pubspec.yaml') {
      for (const [, dep] of text.matchAll(/["']?([A-Za-z0-9_.@/-]+)["']?\s*[:=]\s*["'^~>=<\d]/g)) deps.add(dep.toLowerCase());
    }
  }
  return { root, files, deps };
}

const has = (project, re) => [...project.deps].filter((d) => re.test(d));
const inFiles = (project, re, { code = false } = {}) => project.files.filter((f) => f.deployed && (!code || CODE.test(f.name)) && re.test(f.text)).map((f) => f.name);
const named = (project, re) => project.files.filter((f) => re.test(f.name)).map((f) => f.name);

// Each kind: how it is recognised, how the report names it, its guide, and what only the owner can check.
export const KINDS = {
  shop: {
    label: 'takes money (shop, donations, paid events or subscriptions)',
    reference: 'shop.md',
    detect: (p) => [
      ...has(p, /^(?:stripe|@stripe\/|razorpay|@paypal\/|paypal-|@cashfreepayments\/|cashfree-|pg-sdk-node|paytmchecksum|@lemonsqueezy\/|@paddle\/|square$|@polar-sh\/|@mollie\/|@medusajs\/|@shopify\/|instamojo)/i).map((d) => `${d} in dependencies`),
      ...inFiles(p, /api\.stripe\.com|checkout\.sessions\.create|paymentIntents\.create|api\.razorpay\.com|new\s+Razorpay\s*\(|api-m\.(?:sandbox\.)?paypal\.com|api\.cashfree\.com|api\.lemonsqueezy\.com|api\.paddle\.com|api\.mollie\.com|connect\.squareup\.com/, { code: true }).map((f) => `payment API in ${f}`),
    ],
    manual: [
      "Payment provider dashboard: webhook signing secret set, test keys not used in production, Stripe Radar or the provider's fraud rules on.",
      'Payment provider dashboard: only the domains you use are allowed for checkout redirects.',
    ],
  },
  community: {
    label: 'a community (posts, profiles, messages or uploads by users)',
    reference: 'community.md',
    detect: (p) => [
      ...has(p, /^(?:socket\.io|multer|formidable|busboy|uploadthing|@uploadthing\/|@supabase\/storage-js|sanitize-html|dompurify|isomorphic-dompurify)$/).map((d) => `${d} in dependencies`),
      ...inFiles(p, /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?(?:posts|comments|messages|threads|replies|profiles|reactions|follows|chats)"?\s*\(/i).map((f) => `user content tables in ${f}`),
      ...named(p, /(?:^|\/)(?:api|routes|functions)\/(?:.*\/)?(?:posts?|comments?|messages?|threads?|profiles?|upload)s?(?:\/|\.)/).map((f) => `route ${f}`),
    ],
    manual: ['Moderation: a way to report and block users, and someone who reads the reports.', 'Storage dashboard: which buckets are public, and whether uploads are scanned or limited in size there.'],
  },
  portfolio: {
    label: 'a portfolio, blog or landing page',
    reference: 'portfolio.md',
    detect: (p, { endpoints }) => {
      const site = [
        ...has(p, /^(?:astro|gatsby|@11ty\/eleventy|hexo|vitepress|vuepress|@docusaurus\/core|jekyll|hugo-bin)$/).map((d) => `${d} in dependencies`),
        ...named(p, /^(?:index\.html|public\/index\.html|hugo\.toml|config\.toml|_config\.yml)$/).map((f) => `${f}`),
      ];
      return site.length && endpoints <= 3 ? site : [];
    },
    manual: ['Email (DNS): SPF and DMARC records for the domain you send from, and DKIM switched on at your email provider.', 'Domain registrar: auto-renew on and the account protected with two-factor sign-in.'],
  },
  'hosted-db': {
    label: 'an app on a hosted database (Supabase or Firebase)',
    reference: 'hosted-db.md',
    detect: (p) => [
      ...has(p, /^(?:@supabase\/supabase-js|@supabase\/ssr|firebase|firebase-admin|@react-native-firebase\/app|reactfire)$/).map((d) => `${d} in dependencies`),
      ...named(p, /(?:^|\/)(?:firebase\.json|firestore\.rules|storage\.rules|database\.rules\.json)$/),
      ...named(p, /(?:^|\/)supabase\/(?:config\.toml|migrations\/|functions\/)/).slice(0, 1).map(() => 'supabase folder'),
    ],
    manual: [
      'Supabase dashboard: email sign-up off if unused, CAPTCHA protection on, and every table in the Table Editor shows RLS enabled (tables made in the dashboard are not in your migration files).',
      'Firebase console: the rules actually deployed match the files here, and App Check is on.',
    ],
  },
  ai: {
    label: 'calls a paid AI model',
    reference: 'ai-app.md',
    detect: (p) => [
      ...has(p, /^(?:openai|@anthropic-ai\/sdk|@google\/generative-ai|@google\/genai|ai|@ai-sdk\/\w+|groq-sdk|@mistralai\/mistralai|cohere-ai|replicate|together-ai|@langchain\/\w+|langchain|anthropic|google-generativeai)$/).map((d) => `${d} in dependencies`),
      ...inFiles(p, /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai\/api|api\.groq\.com|api\.mistral\.ai/, { code: true }).map((f) => `model API in ${f}`),
    ],
    manual: ['AI provider dashboard: a hard monthly spending limit on the project or key, not only an alert.'],
  },
  saas: {
    label: 'a SaaS or dashboard with several customers',
    reference: 'saas.md',
    detect: (p) => inFiles(p, /\b(?:organi[sz]ation_id|tenant_id|team_id|workspace_id|org_id|account_id)\b/).slice(0, 3).map((f) => `customer IDs in ${f}`),
    manual: [],
  },
  booking: {
    label: 'bookings, waitlists, events or a newsletter',
    reference: 'booking.md',
    detect: (p) => [
      ...has(p, /^(?:twilio|msg91|textlocal|@vonage\/server-sdk|plivo|africastalking)$/).map((d) => `${d} in dependencies (sends SMS)`),
      ...inFiles(p, /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?(?:bookings?|appointments?|reservations?|waitlist\w*|rsvps?|slots?|subscribers?|newsletter\w*|attendees?)"?\s*\(/i).map((f) => `booking tables in ${f}`),
      ...named(p, /(?:^|\/)(?:api|routes|functions)\/(?:.*\/)?(?:book|booking|bookings|waitlist|subscribe|newsletter|rsvp|reserve)(?:\/|\.)/).map((f) => `route ${f}`),
    ],
    manual: ['SMS provider dashboard: countries you do not serve are blocked, and fraud protection (for example Twilio Verify Fraud Guard) is on.'],
  },
  api: {
    label: 'an API or mobile app backend',
    reference: 'api-and-bots.md',
    detect: (p) => {
      const server = has(p, /^(?:express|fastify|hono|koa|@nestjs\/core|flask|fastapi|django|djangorestframework|gin|elysia)$/);
      const front = has(p, /^(?:react|react-dom|vue|svelte|next|nuxt|@angular\/core|solid-js|astro)$/);
      const mobile = [...has(p, /^(?:expo|react-native)$/), ...named(p, /^pubspec\.yaml$/)];
      const spec = named(p, /(?:^|\/)(?:openapi|swagger)\.(?:json|ya?ml)$/);
      return [...(server.length && !front.length ? server.map((d) => `${d} with no web front end`) : []), ...mobile.map((d) => `${d} (mobile app)`), ...spec];
    },
    manual: [],
  },
  'chat-bot': {
    label: 'a Telegram, Discord or WhatsApp bot, or incoming webhooks',
    reference: 'api-and-bots.md',
    detect: (p) => [
      ...has(p, /^(?:telegraf|node-telegram-bot-api|grammy|discord\.js|discord-interactions|whatsapp-web\.js|@whiskeysockets\/baileys|python-telegram-bot|aiogram|discord\.py)$/).map((d) => `${d} in dependencies`),
      ...inFiles(p, /api\.telegram\.org\/bot|graph\.facebook\.com\/v[\d.]+\/\w+\/messages|discord\.com\/api\/(?:v\d+\/)?interactions/, { code: true }).map((f) => `bot API in ${f}`),
    ],
    manual: ['Bot platform settings: the webhook secret (Telegram secret_token, Discord public key, WhatsApp app secret) is set and only your server knows it.'],
  },
  server: {
    label: 'runs on a server you rent or manage',
    reference: 'server.md',
    detect: (p) => named(p, /(?:^|\/)(?:Dockerfile|docker-compose\.ya?ml|compose\.ya?ml|nginx\.conf|Caddyfile|ecosystem\.config\.[cm]?js|[\w-]+\.service)$/),
    manual: [
      'On the server: SSH by key only (no passwords), no database port open to the internet, backups that you have restored at least once.',
      'On the server: automatic security updates on, and a firewall that allows only the ports you serve.',
    ],
  },
  wordpress: {
    label: 'WordPress or a hosted builder (Shopify, Wix, Webflow)',
    reference: 'wordpress-and-builders.md',
    detect: (p) => named(p, /(?:^|\/)(?:wp-config(?:-sample)?\.php|wp-content\/|layout\/theme\.liquid|config\/settings_schema\.json)/).slice(0, 3),
    manual: ['Admin accounts: two-factor sign-in for every admin, and no shared logins.', 'Plugins and apps: remove the ones you do not use, and keep the rest updated.'],
  },
};

/** [{ kind, label, evidence }]. `chosen` (from --kind) replaces detection. */
export function detectKinds(project, { endpoints = 0, chosen } = {}) {
  if (chosen?.length) {
    const unknown = chosen.filter((k) => !KINDS[k]);
    if (unknown.length) throw new Error(`Unknown kind: ${unknown.join(', ')}. Known kinds: ${Object.keys(KINDS).join(', ')}`);
    return chosen.map((kind) => ({ kind, label: KINDS[kind].label, evidence: ['chosen with --kind'] }));
  }
  return Object.entries(KINDS)
    .map(([kind, def]) => ({ kind, label: def.label, evidence: [...new Set(def.detect(project, { endpoints }))].slice(0, 3) }))
    .filter((k) => k.evidence.length);
}

/** What only the owner can check, by hosting platform. Lesson: old deployment copies stay online. */
export function platformChecklist(platforms) {
  const items = [];
  if (platforms.includes('cloudflare')) items.push('Cloudflare Pages and Workers keep every earlier deployment online at its own address, running the old code: Settings, General, Enable access policy (or delete old deployments).');
  if (platforms.includes('vercel-or-next')) items.push('Vercel keeps earlier and preview deployments online: turn on Deployment Protection for them.');
  if (platforms.includes('netlify')) items.push('Netlify keeps deploy previews and old deploys online: protect them with a password or remove them.');
  if (platforms.length) items.push('Before turning on bot filtering at the edge (for example Bot Fight Mode), list what calls the site from outside (scheduled jobs, payment and chat webhooks) and allow those first: the outside callers this run found are listed in the findings.');
  return items;
}
