# Coverage

What security-spidey checks, mapped to the standards people use to judge web security. Read it as "where to look", not as a certificate: a mapping by category says a check exists for part of that category, never that the category is handled.

**How each item is covered**

- **Auto**: built-in checks run on every scan, with no extra tools. Node only.
- **Scanner**: an optional tool does it (Trivy, Semgrep, betterleaks, zizmor, ZAP). If the tool is missing, the report lists the check under "Not checked".
- **Probe**: a live check that runs only with `--probe`, which the skill asks for each project.
- **Traced**: Claude follows the code by hand, guided by `SKILL.md` and the guide for that kind of site. This is as good as the trace that is done, and it is not automatic.
- **By hand**: listed in the report's "Not checked" section for the owner to look at (dashboards, settings, things only a person can judge).
- **Not covered**: nothing in security-spidey looks at it.

Versions: OWASP Top 10 2025, ASVS 5.0.0 Level 1, API Security Top 10 2023, LLM Top 10 2026, Automated Threats handbook v1.30 (OAT-001 to OAT-021).

## OWASP Top 10 (2025)

| Category | Coverage | What runs |
| --- | --- | --- |
| A01 Broken Access Control | Auto, Probe, Traced | Admin routes with no login; records fetched by ID with no owner check (from route names, so a starting list); users setting their own role, plan or balance; open Firebase and Supabase rules, views that skip row-level rules, public buckets; any website reading pages as a signed-in visitor (Probe). Who may see which record is Traced. |
| A02 Security Misconfiguration | Auto, Scanner, Probe, By hand | Security headers, HTTPS redirect, cookie flags, framing; `.env`, backups and source maps in the published folder; Firebase test mode; `.env`, `.git`, backups on the live site (Probe); Docker and infrastructure files (Trivy); passive live scan (ZAP); old and preview deployments (By hand). |
| A03 Software Supply Chain Failures | Scanner, Auto | Known-vulnerable dependencies (Trivy); GitHub Actions workflows (zizmor and Auto); unpinned imports in deployed functions; outside scripts loaded without an integrity hash. Not covered: a malicious package that has no advisory yet. |
| A04 Cryptographic Failures | Auto, Scanner | Forms and files over plain HTTP, missing HSTS, secrets in files (Trivy, betterleaks, Auto) and in browser code (Auto). Not covered: algorithm choices, password hashing settings (Traced only), TLS configuration. |
| A05 Injection | Auto, Scanner, Traced | Text shown as HTML without cleaning, AI output shown as HTML, database functions that run SQL built from arguments, workflow command injection (Auto); code patterns such as SQL injection (Semgrep); an active ZAP scan on local addresses only. No injection payloads are ever sent to a live site. |
| A06 Insecure Design | Auto, Traced | Prices and amounts taken from the browser, orders marked paid by the return page, card testing, coupon guessing, payment messages counted twice, emails that can be sent again, AI calls anyone can run up. Business logic beyond these is Traced and By hand. |
| A07 Authentication Failures | Auto, Traced | Public sign-ups, forms and emails with no bot gate (the bot-gate audit); bot widgets never verified on the server; unlimited password guessing and password resets; revealing which emails have an account. Reset-token and MFA flows are Traced. |
| A08 Software or Data Integrity Failures | Auto, Scanner | Unsigned payment and bot webhooks, signature checks switched off or with no time limit; outside scripts without integrity hashes; `pull_request_target` workflows that check out the pull request (Auto and zizmor). |
| A09 Security Logging and Alerting Failures | Not covered | The under-attack guide says what to log and watch during an incident, but nothing checks that logging exists. |
| A10 Mishandling of Exceptional Conditions | Auto, Traced | Checks that let a request through when they fail, or when their secret is missing. Every branch on errors and timeouts is Traced (`SKILL.md` step 3). |

## ASVS 5.0.0, Level 1 (by chapter)

Level 1 is about a fifth of ASVS, and ASVS itself says it is not fully testable from outside. This table maps chapters, not individual requirements.

| Chapter | Coverage | What runs |
| --- | --- | --- |
| V1 Encoding and Sanitization | Auto, Scanner | HTML sinks in JSX, Vue, Svelte, EJS, Handlebars, Nunjucks, Jinja and Astro; Semgrep patterns. |
| V2 Validation and Business Logic | Auto, Traced | Server-side prices, mass assignment, bot gates on writes and sends (anti-automation). |
| V3 Web Frontend Security | Auto | CSP, framing, nosniff, Referrer-Policy, cookie flags, integrity hashes, mixed content. |
| V4 API and Web Service | Auto, Probe, Traced | Mass assignment, CORS (Probe), endpoint list. |
| V5 File Handling | Auto | Uploads with no type or size check, photo location data kept. |
| V6 Authentication | Auto, Traced | Guessing limits, email enumeration, bot gates on sign-up. |
| V7 Session Management | Auto, Traced | Cookie flags in code and on the live site. |
| V8 Authorization | Auto, Traced | Admin routes, IDOR starting list, database rules. |
| V9 Self-contained Tokens | Traced | JWT handling is not checked automatically. |
| V10 OAuth and OIDC | Not covered | The SaaS guide lists what to check by hand. |
| V11 Cryptography | Scanner (secrets only) | Secrets in files. Algorithm and key-management requirements are not covered. |
| V12 Secure Communication | Auto | HTTPS redirect, HSTS, plain-HTTP forms and files. TLS settings are not covered (testssl.sh is linked in the server guide). |
| V13 Configuration | Auto, Scanner, Probe | Published secrets and backups, source maps, X-Powered-By, secret keys in browser code, Trivy misconfigurations. |
| V14 Data Protection | Auto, By hand | Photo location data, secrets in the browser; the personal-data guide (DPDP, GDPR) for the rest. |
| V15 Secure Coding and Architecture | Scanner, Auto | Vulnerable dependencies, unpinned imports. |
| V16 Security Logging and Error Handling | Auto (partial) | Fail-open error branches. Logging is not covered. |
| V17 WebRTC | Not covered | |

## API Security Top 10 (2023)

| Category | Coverage | What runs |
| --- | --- | --- |
| API1 Broken Object Level Authorization | Auto, Traced | Records fetched by ID with no owner check (starting list); database rules. |
| API2 Broken Authentication | Auto, Traced | Guessing limits on sign-in and reset; bot widgets verified on the server. |
| API3 Broken Object Property Level Authorization | Auto | Updates that take the whole request body; users setting their own role or plan, in code and in Supabase policies. |
| API4 Unrestricted Resource Consumption | Auto | AI calls with no login or limit, no answer-length cap, uploads with no size cap, repeatable emails. |
| API5 Broken Function Level Authorization | Auto, Traced | Admin routes with no login. |
| API6 Unrestricted Access to Sensitive Business Flows | Auto | The bot-gate audit (sign-ups, contact forms, email and SMS sends), card testing, coupon guessing. |
| API7 Server Side Request Forgery | Auto | Server fetching an address the user gave. |
| API8 Security Misconfiguration | Auto, Probe | Headers, CORS (Probe), exposed files. |
| API9 Improper Inventory Management | Auto, By hand | The endpoint table; old and preview deployments (By hand). |
| API10 Unsafe Consumption of APIs | Auto, Traced | Unsigned webhooks from payment and chat providers. |

## LLM Top 10 (2026)

| Category | Coverage | What runs |
| --- | --- | --- |
| LLM01 Prompt Injection | Auto (flag), Traced | Flags user text reaching a model that can use tools, for Claude to trace. |
| LLM02 Sensitive Information Disclosure | Auto | AI provider keys in browser code. What the model can see is Traced. |
| LLM03 Excessive Agency | Auto (flag), Traced | Same flag as LLM01. |
| LLM04 Supply Chain | Scanner | Vulnerable dependencies only. |
| LLM05 Data and Model Poisoning | Not covered | |
| LLM06 Unbounded Consumption | Auto, By hand | AI calls anyone can run up, no answer-length cap; provider spending caps (By hand). |
| LLM07 Misinformation | Not covered | |
| LLM08 Hidden Context Exposure | Traced | |
| LLM09 Vector and Embedding Weaknesses | Not covered | |
| LLM10 Improper Output Handling | Auto | AI output shown as HTML. |

## Automated threats (OAT, handbook v1.30)

| Threat | Coverage | What runs |
| --- | --- | --- |
| OAT-001 Carding | Auto | Card testing on checkout and donation endpoints. |
| OAT-002 Token Cracking | Auto | Coupon and gift-card guessing. |
| OAT-003 Cost-Inflation Fraud | Auto | AI calls anyone can run up; email and SMS sends with no gate. |
| OAT-004 Fingerprinting | Not covered | |
| OAT-005 Scalping | Traced, By hand | Shop guide. |
| OAT-006 Expediting | Traced | |
| OAT-007 Credential Cracking | Auto | Unlimited password guessing. |
| OAT-008 Credential Stuffing | Auto (partial), By hand | The same guessing limit; breached-password checks are By hand. |
| OAT-009 CAPTCHA Defeat | Auto (partial) | Widgets never verified on the server. Nothing stops a paid solving service. |
| OAT-010 Card Cracking | Auto | Same check as OAT-001. |
| OAT-011 Scraping | Not covered | |
| OAT-012 Cashing Out | Not covered | |
| OAT-013 Sniping | Not covered | |
| OAT-014 Vulnerability Scanning | Not covered | The under-attack guide covers edge rules. |
| OAT-015 Denial of Service | Not covered | Only resource caps that also appear under API4. |
| OAT-016 Skewing | Not covered | |
| OAT-017 Spamming | Auto | The bot-gate audit, its first job. |
| OAT-018 Footprinting | Auto (partial) | X-Powered-By, source maps, `.DS_Store`. |
| OAT-019 Account Creation | Auto | Sign-ups with no bot gate, including hosted-database and sign-in-library sign-ups. |
| OAT-020 Account Aggregation | Not covered | |
| OAT-021 Denial of Inventory | Traced, By hand | Shop guide. |

## By kind of site

The "first" kinds have automatic checks with a fixture of planted holes and a fixed twin in `tests/fixtures`. The others get a guide, the bot-gate audit, the shared checks and Claude's trace, with fewer checks of their own.

| Kind | Depth | Fixture |
| --- | --- | --- |
| Shop or payments | Automatic checks | `shop-open`, `shop-fixed` |
| Community (posts, profiles, uploads) | Automatic checks | `community-open`, `community-fixed` |
| Portfolio or landing page | Automatic checks | `portfolio-open`, `portfolio-fixed` |
| Supabase or Firebase app | Automatic checks | `supabase-open`, `supabase-fixed`, `firebase-open`, `firebase-fixed` |
| Paid AI app | Automatic checks | `ai-open`, `ai-fixed` |
| Lessons list (fail-open checks, email, workflows, deploys) | Automatic checks | `lessons-open`, `lessons-fixed` |
| SaaS, booking, API or mobile backend, chat bot or webhook, rented server, WordPress or site builder | Guide, shared checks, trace | none |

## What cannot be tested from here

- Anything that needs the owner's accounts: payment, hosting and database dashboards, DNS provider settings, spending caps. These are listed By hand.
- Behaviour that only shows when the site is attacked for real, such as rate limits under load or a provider's fraud rules. security-spidey never sends that traffic to a live site.
- Git history. betterleaks scans files on disk only, because reading history runs `git log -p`, which runs any text filter the project's own git config names. To scan history, run `betterleaks git` yourself on a repository whose config you trust.
- Sub-domains nobody named. Finding them means asking third-party services about the domain, so only the address given and a short list of common names (`www`, `api`, `blog` and so on) are checked.
- What scanners are told to ignore by the project itself. Trivy, betterleaks and zizmor are run so they ignore the project's own ignore files and config. Semgrep still honours a project's `.semgrepignore` and `nosemgrep` comments.

## Measured on OWASP Juice Shop

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0 is a deliberately broken shop with 118 challenges in 16 categories. It was run on this machine from the official packaged build for Node 26 on Windows (checksum checked), on `localhost:3000` only. Two runs:

- **Code:** `spidey.mjs <juice-shop folder> --no-zap`, with Trivy, Semgrep, betterleaks and zizmor installed. 22 seconds.
- **Live:** `spidey.mjs http://localhost:3000 --active --probe`: site checks, probes and an active ZAP scan, allowed because the address is local. 2.5 minutes.

The table is by category, judged from where each finding points in Juice Shop's source. It is not a challenge-by-challenge score.

| Juice Shop category (challenges) | Found | By | Missed |
| --- | --- | --- | --- |
| Injection (14) | SQL built from the request in `routes/login.ts` and `routes/search.ts`; `eval` in `routes/userProfile.ts` and `routes/captcha.ts` | Scanner (Semgrep) | NoSQL injection, and anything built in ways Semgrep's rules do not match |
| Broken Access Control (13) | Wallet balance taken from the request (`routes/wallet.ts`); server fetches a user-given address (`routes/profileImageUrlUpload.ts`); an address looked up with an owner ID the client sends (`routes/address.ts`) | Auto | Another user's basket by ID (`routes/basket.ts`); routes generated by its REST library; the admin page, which is a front-end route |
| Sensitive Data Exposure (17) | Seed passwords in `data/static/users.yml`; hard-coded JWT and HMAC keys and a private key in `lib/insecurity.ts`; directory listing on `/ftp` and others in `server.ts` | Scanner (betterleaks, Semgrep, Trivy) | The live `--probe` did not ask for `/ftp` or `/encryptionkeys` |
| XSS (9) | Text rendered as HTML in three front-end files; an unescaped template | Auto, Scanner (Semgrep) | Reflected and stored XSS that only shows at run time |
| Broken Authentication (10) | Sign-in cookies without protective flags (`routes/updateUserProfile.ts`, `lib/insecurity.ts`); replies that reveal accounts (pattern match) | Auto | Weak password reset questions; JWT tricks such as `alg: none` |
| Unvalidated Redirects (2) | Open redirect in `routes/redirect.ts` | Scanner (Semgrep) | |
| Improper Input Validation (12) | Uploads with no type or size check (`routes/memory.ts`, `routes/profileImageFileUpload.ts`) | Auto | Negative quantities and other business-logic values |
| Security Misconfiguration (5) | No Content-Security-Policy or Referrer-Policy; a permissive cross-origin policy | Auto (headers), Scanner (ZAP) | |
| Cryptographic Issues (5) | Hard-coded keys (above) | Scanner | Weak password hashing |
| Vulnerable Components (9) | Nothing | | The packaged build has no lock file, and Trivy reads lock files only. The report now says so under "Not checked" instead of implying the dependencies were clean |
| Broken Anti Automation (4) | Nothing | | The bot-gate audit saw only 6 endpoint files (Juice Shop wires most routes in one `server.ts`) and flagged none; the weak CAPTCHA on its feedback form needs a trace |
| XXE (2), Insecure Deserialization (3) | Nothing | | Not covered by the built-in checks or the Semgrep rules that ran |
| AI chatbot challenges | User text reaching a model that can use tools, and no cap on answer length, in `routes/chat.ts` | Auto | Prompt injection itself needs a live model test |
| Observability, Obscurity, Miscellaneous (13) | Nothing | | Mostly run-time puzzles |

**What the run changed in security-spidey.** Three check fixes came out of it, each with a test that fails without it: Express routes written as handler factories are now seen as request handlers (6 handlers were checked before, 49 after); a comment or variable that mentions SSRF no longer counts as a guard against it; and the record-by-ID check now reads the shorthand `where: { id }` and owner columns spelled `UserId`, but does not count an owner the client sends (`UserId: req.body.UserId`) as an owner check. That is why `routes/address.ts` is still flagged: it takes the owner from the request body, which is safe in Juice Shop only because a middleware overwrites the body with the signed-in user. A fourth change adds the missing-lock-file note.

**Limits it showed.**

- The active ZAP scan found little: Juice Shop is a single-page app, and ZAP's plain spider follows links, not the API calls the page makes. An AJAX spider or an imported API description would reach more; security-spidey does not do either yet.
- betterleaks reported 741 matches, most of them in the minified front-end bundle and in test files. The report groups them under one finding, but the count is noise for an app like this.
- A pattern check misses holes that span files: the basket lookup is missed because the owner check reads the route together with the files it imports, and two of them match (`user.id` in `lib/insecurity.ts`, `UserId:` in `models/basket.ts`).
- The bot-gate audit counts an Express app whose routes are all wired in one `server.ts` as a single endpoint file, so its table is thin for apps built that way.

## Cold test with a cheaper model

A smaller model (Claude Haiku) was given only `SKILL.md` and told to audit a copy of the `shop-open` fixture, with no access to the tests, these docs or the scripts' source. The fixture's "planted" comments were removed, and one hole the automatic checks cannot see was added: a signed-in cart route that accepts any quantity, including negative ones.

| Run | Planted holes reported (of 11) | Trace-only hole | Change made after it |
| --- | --- | --- | --- |
| 1 | 11, with a sensible top three | Missed. It saw that the quantity had no bound, then called the route a false positive because it needs a login | `SKILL.md` step 4 now says a login settles who can call an endpoint, not what a signed-in user can do, and that the kind guide's trace list applies to every endpoint |
| 2 | 11 | Found: negative and fractional quantities are stored. It judged that they reach no payment in this code, which is correct for this fixture | None needed |

Both runs asked the questions the skill requires (confirm the kind, ask before `--probe`), chose the safe default when no one could answer, and changed nothing.

The same model was then given only `/spidey-review` on the same project. It reported all 11 planted holes and the cart quantity, proposed 11 numbered changes each with the test that would prove it, listed what only the owner can do, and ended by asking which changes to make. A checksum of every project file before and after showed nothing had changed; the only files written were the report's own folder.
