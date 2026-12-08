# Sources

Every project below was looked up with `gh api repos/<owner>/<name>` on 9 December 2026: whether it exists, whether it is archived, its last push and the licence GitHub reports. Where GitHub reports NOASSERTION, the licence file was read where noted. 117 repositories were assessed: 24 adopted, 63 linked, 2 used for ideas only, 28 rejected.

- **adopt**: run by security-spidey, or recommended to users as the default for a fix.
- **link**: pointed to from a guide or a finding, not run.
- **ideas only**: its idea was rebuilt here in our own words and code, with credit in [CREDITS.md](../CREDITS.md).
- **reject**: does not fit. The reason says why.

Nothing from these projects is copied into this repository. Share-alike (CC BY-SA) material and GPL or AGPL code are linked or run only.

## Repositories

| Repository | Archived | Last push | Licence | Verdict | Why |
| --- | --- | --- | --- | --- | --- |
| [0xbigshaq/firepwn-tool](https://github.com/0xbigshaq/firepwn-tool) | no | 2026-04-26 | GPL-3.0 | reject | Tests rules against a live app. GPL. |
| [ajinabraham/njsscan](https://github.com/ajinabraham/njsscan) | no | 2026-10-27 | LGPL-3.0 | reject | No Windows support; wraps semgrep |
| [ajv-validator/ajv](https://github.com/ajv-validator/ajv) | no | 2026-09-06 | MIT | link | Input validation. |
| [altcha-org/altcha](https://github.com/altcha-org/altcha) | no | 2026-12-05 | MIT | adopt (recommend) | Self-hosted proof-of-work CAPTCHA alternative. |
| [animir/node-rate-limiter-flexible](https://github.com/animir/node-rate-limiter-flexible) | no | 2026-12-05 | ISC | adopt (recommend) | Atomic counters, many backends. |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | no | 2026-02-11 | MIT | link | Diff-only AI review. "not hardened against prompt injection". Its false-positive filter excludes DoS, "Rate limiting concerns" and resource exhaustion, which is exactly security-spidey's bot-abuse focus, so the two complement each other |
| [apostrophecms/apostrophe](https://github.com/apostrophecms/apostrophe) | no | 2026-12-08 | package MIT (repo root null) | adopt (recommend) | npm `sanitize-html` v2.18.2 now lives here. |
| [apostrophecms/sanitize-html](https://github.com/apostrophecms/sanitize-html) | yes | 2026-02-26 | MIT | link to new path | README says it moved to the monorepo. |
| [aquasecurity/kube-bench](https://github.com/aquasecurity/kube-bench) | no | 2026-11-30 | Apache-2.0 | reject (out of scope) | Kubernetes CIS checks that run as a job inside the cluster. The README points to Trivy for the same scanning. |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | no | 2026-12-08 | Apache-2.0 | adopt, with caution | Critical advisory GHSA-69fq-xp46-6x23: malicious v0.69.4 binaries (19 Mar 2026), 76 of 77 hijacked trivy-action tags, setup-trivy tags, and malicious Docker Hub images v0.69.5 and v0.69.6. Pin an exact version, verify sigstore, never use `latest`. Later advisories: path traversal via a crafted DB (high, Jun 2026), plugin manager path traversal (Jun 2026) |
| [arcjet/arcjet-js](https://github.com/arcjet/arcjet-js) | no | 2026-12-04 | Apache-2.0 | link | Bot protection, rate limits, prompt-injection detection. |
| [azu/request-filtering-agent](https://github.com/azu/request-filtering-agent) | no | 2026-12-07 | MIT | link | http(s).Agent that blocks private and reserved IPs (SSRF). 28 stars. |
| [Bearer/bearer](https://github.com/Bearer/bearer) | no | 2026-12-07 | NOASSERTION; LICENSE.txt is Elastic License 2.0 | reject | Not OSI-licensed; no Windows binary |
| [betterleaks/betterleaks](https://github.com/betterleaks/betterleaks) | no | 2026-12-08 | MIT | adopt (optional, v1.10.1 pinned) | Gitleaks successor by the same maintainers. Run on files only, always with --redact and never with --validation. In v2, -v turns on live checking of found secrets, so the pin matters. |
| [bijoutrouvaille/fireward](https://github.com/bijoutrouvaille/fireward) | no | 2023-04-10 | MIT | reject | A rules DSL, not a linter. Stale. |
| [bunkerity/bunkerweb](https://github.com/bunkerity/bunkerweb) | no | 2026-12-08 | AGPL-3.0 | link | A WAF and reverse proxy built on NGINX, for Linux, Docker, Swarm or Kubernetes, with a web UI. The README links docs for v1.6.19. |
| [cashfree/cashfree-pg-sdk-nodejs](https://github.com/cashfree/cashfree-pg-sdk-nodejs) | no | 2026-11-23 | Apache-2.0 | link | `PGVerifyWebhookSignature`. |
| [chaitin/SafeLine](https://github.com/chaitin/SafeLine) | no | 2026-11-23 | GPL-3.0 | link | A self-hosted WAF with bot defence, IP rate limiting and access lists. Install guide: https://docs.waf.chaitin.com/en/GetStarted/Deploy. 23,566 stars. |
| [ChFlick/firecode](https://github.com/ChFlick/firecode) | no | 2023-09-27 | MIT | reject | VS Code extension, stale. |
| [CISOfy/lynis](https://github.com/CISOfy/lynis) | no | 2026-11-20 | GPL-3.0 (confirmed) | adopt (server self-check) | The README says nothing needs compiling or installing: `git clone https://github.com/CISOfy/lynis` then `cd lynis && ./lynis audit system`. It is also packaged for Linux, BSD and macOS. To run as root, the README suggests `chown -R 0:0` first. Latest tag 3.1.7 (2026-06-25). The README does not say the scan is read-only. |
| [colinhacks/zod](https://github.com/colinhacks/zod) | no | 2026-12-02 | MIT | link | Input validation. |
| [composer/composer](https://github.com/composer/composer) | no | 2026-12-08 | MIT | link | The PHP package manager; its audit command checks PHP dependencies. |
| [corazawaf/coraza](https://github.com/corazawaf/coraza) | no | 2026-12-08 | Apache-2.0 | link (advanced) | A Go WAF library that runs CRS v4. Per the README, the Caddy plugin is "stable, needs a maintainer", and the HAProxy, C library (nginx) and Traefik integrations are experimental. |
| [coreruleset/coreruleset](https://github.com/coreruleset/coreruleset) | no | 2026-12-08 | Apache-2.0 | link | A rule set for ModSecurity or Coraza, not a standalone tool. Docs at coreruleset.org. |
| [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) | no | 2026-12-07 | MIT | link (recommended for servers) | Detects attacks in logs (IDS/IPS) and has a WAF ("AppSec") built on Coraza that loads CRS rules, plus a community blocklist and a JavaScript proof-of-work challenge for bots. The README says to install from docs.crowdsec.net (Linux, Windows, Docker and others). 15,995 stars. |
| [cure53/DOMPurify](https://github.com/cure53/DOMPurify) | no | 2026-12-08 | API: Apache-2.0. package.json: `(MPL-2.0 OR Apache-2.0)`. LICENSE file: Apache text only. | adopt (recommend) | DOM-based XSS sanitiser. |
| [DigitalTrustCenter/sectxt](https://github.com/DigitalTrustCenter/sectxt) | no | 2025-12-11 | EUPL-1.2 | link (optional checker) | Python parser and validator for RFC 9116 security.txt files. |
| [disposable-email-domains/disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) | no | 2026-12-08 | CC0 (LICENSE.txt; GitHub shows NOASSERTION) | adopt | `disposable_email_blocklist.conf`. CC0 means it can be vendored freely. |
| [docker/docker-bench-security](https://github.com/docker/docker-bench-security) | no | 2026-06-04 | Apache-2.0 | link (only if the server runs Docker) | Checks against CIS Docker Benchmark v1.6.0 via `sudo sh docker-bench-security.sh`. Releases look stale. |
| [domainaware/checkdmarc](https://github.com/domainaware/checkdmarc) | no | 2026-10-13 | Apache-2.0 | link | A thorough SPF and DMARC checker (Python). The DNS check here does the common cases in Node. |
| [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | no | 2025-02-08 | CC-BY-4.0 | ideas only | Which hosting services leave a name claimable when the DNS record outlives the account. Informed the takeover suffix list; linked from the finding. CC-BY-4.0, credited. |
| [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) | no | 2026-12-08 | GPL-3.0 | reject | GPL-3.0 data, and technology fingerprinting is not needed for these checks. |
| [eslint-community/eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security) | no | 2026-10-30 | Apache-2.0 | link | Useful only if the project already runs ESLint; known to be noisy (not verified here) |
| [express-rate-limit/express-rate-limit](https://github.com/express-rate-limit/express-rate-limit) | no | 2026-12-04 | MIT | adopt (recommend) | Basic Express middleware. |
| [expressjs/csurf](https://github.com/expressjs/csurf) | yes | 2025-05-14 | MIT | reject | Archived. Flag it when found in a project's dependencies. |
| [fabpot/local-php-security-checker](https://github.com/fabpot/local-php-security-checker) | yes | 2024-08-02 | AGPL-3.0 | reject | README: archived; "Use `composer audit` instead" |
| [fail2ban/fail2ban](https://github.com/fail2ban/fail2ban) | no | 2026-12-08 | NOASSERTION in the API; `COPYING` contains GPL v2 text (I did not see "or later") | link | Reads logs and bans IPs through firewall rules. The README says most distributions package it, and warns it does not replace strong authentication. |
| [fingerprintjs/BotD](https://github.com/fingerprintjs/BotD) | no | 2026-12-05 | MIT | link | Detects basic bots. README says stability-only maintenance, no new features. |
| [firebase/firebase-js-sdk](https://github.com/firebase/firebase-js-sdk) | no | 2026-12-08 | repo NOASSERTION; package Apache-2.0 | link | `@firebase/rules-unit-testing` v6.0.0. Needs the emulator running. |
| [firebase/firebase-tools](https://github.com/firebase/firebase-tools) | no | 2026-12-08 | MIT | link | Emulator. Its init template holds the test-mode rule (see Firebase section). |
| [firebase/quickstart-testing](https://github.com/firebase/quickstart-testing) | no | 2026-12-08 | Apache-2.0 | link | Samples for rules tests. |
| [GenAI-Security-Project/GenAI-LLM-Top10](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10) | no | 2026-08-27 | null (old repo README says CC BY-SA 4.0) | link | Source of the LLM Top 10 2026 list used in docs/coverage.md. |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | no | 2026-11-25 | MIT | link | Secret scanning. |
| [google/osv-scanner](https://github.com/google/osv-scanner) | no | 2026-12-08 | Apache-2.0 | adopt | Lockfile-based dependency scanning; single binary per OS; clear privacy section; exit code 1 means vulnerabilities found |
| [guardrails-ai/guardrails](https://github.com/guardrails-ai/guardrails) | no | 2026-12-08 | Apache-2.0 | link | Runtime guardrails. |
| [helmetjs/helmet](https://github.com/helmetjs/helmet) | no | 2026-12-08 | MIT | adopt (recommend) | Security headers for Express. |
| [Instamojo/instamojo-php](https://github.com/Instamojo/instamojo-php) | no | 2021-06-11 | MIT | reject | Stale. |
| [JA3G3R/agneyastra](https://github.com/JA3G3R/agneyastra) | no | 2026-10-05 | none | reject | Live misconfiguration testing, no licence. |
| [jtesta/ssh-audit](https://github.com/jtesta/ssh-audit) | no | 2026-12-05 | MIT | adopt (server guide) | Audits an SSH server configuration over the network, so it can run from a laptop against a rented server. |
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | no | 2026-12-08 | MIT | adopt (practice target) | Deliberately vulnerable shop used for the practice run in docs/coverage.md. v20.5.0, run on localhost only. |
| [JulindM/firestore-rules-lsp](https://github.com/JulindM/firestore-rules-lsp) | no | 2026-08-24 | none | reject | Language server, no licence. |
| [lirantal/lockfile-lint](https://github.com/lirantal/lockfile-lint) | no | 2026-11-25 | Apache-2.0 | adopt (optional) | Checks lockfile hosts and HTTPS (`--allowed-hosts npm --validate-https`); runs on Node with no binary needed |
| [lissy93/web-check](https://github.com/lissy93/web-check) | no | 2026-12-02 | MIT | reject | A large web app that probes ports and calls many third-party services. |
| [lmsqueezy/lemonsqueezy.js](https://github.com/lmsqueezy/lemonsqueezy.js) | no | 2024-11-05 | MIT | link | Official SDK, but no push in about two years. |
| [lovell/sharp](https://github.com/lovell/sharp) | no | 2026-12-07 | Apache-2.0 | adopt (recommend) | Strips metadata by default (see sharp note at the end). |
| [mdn/mdn-http-observatory](https://github.com/mdn/mdn-http-observatory) | no | 2026-12-08 | MPL-2.0 | link | Header grading, but needs Node 24 and an npx download. The header check here follows Helmet instead. |
| [meta-llama/PurpleLlama](https://github.com/meta-llama/PurpleLlama) | no | 2026-12-08 | NOASSERTION | link | Tools to assess LLM security. Licence not read. |
| [microsoft/PyRIT](https://github.com/microsoft/PyRIT) | no | 2026-12-08 | MIT | link | AI red-teaming toolkit. Azure/PyRIT is the archived old home. |
| [mozilla/http-observatory](https://github.com/mozilla/http-observatory) | yes | 2024-10-22 | MPL-2.0 | reject | Archived; replaced by mdn/mdn-http-observatory. |
| [mozilla/ssl-config-generator](https://github.com/mozilla/ssl-config-generator) | yes | 2026-05-28 | MPL-2.0 | reject | Archived; the generator site is still linked from the server guide. |
| [newren/git-filter-repo](https://github.com/newren/git-filter-repo) | no | 2026-12-05 | NOASSERTION in the API; `COPYING` says most files are MIT (also usable under git's GPL licences), with exceptions such as the test harness | adopt (leaked-key flow) | GitHub's docs require ≥2.47 for `--sensitive-data-removal`. Latest release v2.47.0 (2024-12-04). It is one Python file and needs python3 ≥ 3.6. |
| [NVIDIA/garak](https://github.com/NVIDIA/garak) | no | 2026-12-07 | Apache-2.0 | link | LLM vulnerability scanner. Probes a live model, so out of scope for static tracing. |
| [NVIDIA/NeMo-Guardrails](https://github.com/NVIDIA/NeMo-Guardrails) | no | 2026-12-08 | NOASSERTION | link | Runtime guardrails library. Licence not read. |
| [opengrep/opengrep](https://github.com/opengrep/opengrep) | no | 2026-12-07 | LGPL-2.1 | adopt, conditional on rule source | Fork of Semgrep v1.100.0 with cross-file taint and native Windows binary. Rule source is unresolved: opengrep/opengrep-rules is archived ("intended for research, testing & benchmarking"), and opengrep/skills examples use `--config p/default`, i.e. Semgrep's registry and its rules licence |
| [oshp/oshp-validator](https://github.com/oshp/oshp-validator) | yes | 2026-01-25 | GPL-3.0 | reject | Archived. |
| [ossf/scorecard](https://github.com/ossf/scorecard) | no | 2026-12-08 | Apache-2.0 | link | README says "you must authenticate" (GITHUB_AUTH_TOKEN etc.) to avoid API rate limits. A `--local` flag exists: "local folder to check (runs only file-based checks; repository host checks… are skipped)" [src options/flags.go] |
| [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | no | 2026-12-07 | Apache-2.0 | link (with caveat) | This repo is libmodsecurity v3, which needs a separate connector. The README says v2 for Apache is still maintained on the `v2/master` branch. Too heavy for beginners. |
| [OWASP/API-Security](https://github.com/OWASP/API-Security) | no | 2026-09-22 | NOASSERTION (README says CC BY-SA 4.0) | link | `editions/` holds only 2019 and 2023, on both master and develop |
| [OWASP/ASVS](https://github.com/OWASP/ASVS) | no | 2026-12-08 | CC-BY-SA-4.0 | link | 5.0.0 is latest stable (May 2025); the next target is 5.0.1 |
| [OWASP/CheatSheetSeries](https://github.com/OWASP/CheatSheetSeries) | no | 2026-12-08 | CC-BY-SA-4.0 | link only | Share-alike licence: link to it, don't copy into an MIT repo. |
| [OWASP/crAPI](https://github.com/OWASP/crAPI) | no | 2026-11-09 | Apache-2.0 | link (Docker only) | The README offers Docker plus docker compose ≥1.27.0 (`deploy/docker`), Vagrant, or Kubernetes/minikube (in docs/setup.md). It gives no Node or native route. Latest release v1.1.6 (2025-09-30). |
| [OWASP/Top10](https://github.com/OWASP/Top10) | no | 2026-09-24 | NOASSERTION | link | README: "OWASP Top 10 2025 - RELEASED"; 2021 marked SUPERSEDED |
| [OWASP/wstg](https://github.com/OWASP/wstg) | no | 2026-12-08 | CC-BY-SA-4.0 | link | Last stable release is v4.2 (2020-12-03). README says "currently working on release version 5.0" and asks people to cite versioned IDs `WSTG-v42-…` |
| [OWASP/www-project-automated-threats-to-web-applications](https://github.com/OWASP/www-project-automated-threats-to-web-applications) | no | 2026-09-03 | null | link | OAT list in `assets/oats/EN`; changelog v1.30 (17 Mar 2026) renamed OAT-003 |
| [OWASP/www-project-top-10-for-large-language-model-applications](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications) | no | 2026-08-05 | NOASSERTION | link (redirect) | README: "legacy entry point and historical archive"; active work moved to GenAI-Security-Project/GenAI-LLM-Top10; "Current release: OWASP GenAI LLM Top 10 2026 — published August 4, 2026" |
| [PaddleHQ/paddle-node-sdk](https://github.com/PaddleHQ/paddle-node-sdk) | no | 2026-12-07 | Apache-2.0 | link | `paddle.webhooks.unmarshal`. |
| [paypal/PayPal-node-SDK](https://github.com/paypal/PayPal-node-SDK) | no | ? | n/a | reject | Repository no longer found on GitHub. |
| [paytm/Paytm_Node_Checksum](https://github.com/paytm/Paytm_Node_Checksum) | no | 2023-09-17 | none | link | `PaytmChecksum.generateSignature` / `verifySignature`, SHA-256. |
| [PhonePe/phonepe-pg-sdk-node](https://github.com/PhonePe/phonepe-pg-sdk-node) | no | 2026-10-14 | Apache-2.0 | link | README shows `client.validateCallback(username, password, authorizationHeader, body)`. 1 star. |
| [polarsource/polar](https://github.com/polarsource/polar) | no | 2026-12-08 | Apache-2.0 | link | Current SDK home. |
| [polarsource/polar-js](https://github.com/polarsource/polar-js) | yes | 2026-09-17 | MIT | reject | README: SDK moved to `polarsource/polar` under `sdk/typescript`. |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | no | 2026-12-08 | MIT | reject (live sites) | Its exposure and misconfiguration templates include POST requests and high-volume ones, and tags cannot hold it to GET only. Contacts its servers unless told not to. |
| [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | no | 2026-12-08 | MIT | ideas only | The list of well-known leaked-file paths (.env, .git, backups) informed the --probe list, rebuilt in Node. MIT, credited. |
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) | no | 2026-12-08 | MIT | reject | Subdomain discovery sends the domain to third-party services. Listed as not checked instead. |
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | no | 2026-12-08 | MIT | link | Prompt evals and red-teaming against live endpoints. |
| [protectai/llm-guard](https://github.com/protectai/llm-guard) | yes | 2026-07-08 | MIT | reject | README says archived and no longer maintained. |
| [Psifi-Solutions/csrf-csrf](https://github.com/Psifi-Solutions/csrf-csrf) | no | 2026-11-01 | NOASSERTION (text reads as ISC) | link | Stateless double-submit-cookie CSRF for Express. |
| [punk-security/dnsReaper](https://github.com/punk-security/dnsReaper) | no | 2025-10-06 | AGPL-3.0 | reject | AGPL-3.0 and little activity since 2025. The takeover idea is covered by a Node DNS check. |
| [PyCQA/bandit](https://github.com/PyCQA/bandit) | no | 2026-12-08 | Apache-2.0 | link (Python projects) | Python-only SAST; pip only |
| [pypa/pip-audit](https://github.com/pypa/pip-audit) | no | 2026-12-01 | Apache-2.0 | link | README security model: "If you wouldn't `pip install` it, you should not `pip audit` it" (it resolves dependencies). osv-scanner covers Python lockfiles without this risk |
| [razorpay/razorpay-node](https://github.com/razorpay/razorpay-node) | no | 2026-08-28 | MIT | link (identifier source) | `lib/utils/razorpay-utils.js` exports `validateWebhookSignature` and `validatePaymentVerification`. |
| [RetireJS/retire.js](https://github.com/RetireJS/retire.js) | no | 2026-12-08 | Apache-2.0 | adopt (optional) | Finds vulnerable vendored front-end JS such as copied jquery.min.js, which npm audit misses |
| [rtyley/bfg-repo-cleaner](https://github.com/rtyley/bfg-repo-cleaner) | no | 2025-01-19 | GPL-3.0 | reject (mention only) | GitHub's current page on removing sensitive data does not mention BFG and uses only git-filter-repo. |
| [securitytxt/security-txt](https://github.com/securitytxt/security-txt) | no | 2026-11-09 | NOASSERTION in the API; `LICENSE` only points to IETF IPR terms for RFC 9116 | link | The project repo for the RFC 9116 standard. It points to the RFC and the IANA registry of security.txt fields. |
| [securitytxt/securitytxt.org](https://github.com/securitytxt/securitytxt.org) | no | 2026-09-07 | MIT | link (generator) | A static website. The repo includes a form-based generator (`js/genform.js`, `genform`), so securitytxt.org can be linked as the generator. |
| [semgrep/semgrep](https://github.com/semgrep/semgrep) | no | 2026-12-08 | LGPL-2.1 | adopt (optional) | Run with the p/default rules and metrics off. No release binaries; Windows support is labelled beta, so it stays optional. |
| [sindresorhus/file-type](https://github.com/sindresorhus/file-type) | no | 2026-11-14 | MIT | adopt (recommend) | Magic-byte detection. v22.3.0 is ESM-only and needs Node >=22 (fine to recommend, too new for our own core). |
| [SocketDev/socket-cli](https://github.com/SocketDev/socket-cli) | no | 2026-12-08 | NOASSERTION; LICENSE file is MIT | reject | Needs an account or token; reachability mode downloads an engine and installs dependencies |
| [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) | no | 2026-12-07 | GPL-2.0-or-later with extra terms | reject | Intrusive, and its licence (GPL-2.0-or-later with extra terms) counts a program that runs it and parses its results as a derivative work. |
| [square/square-nodejs-sdk](https://github.com/square/square-nodejs-sdk) | no | 2026-12-04 | MIT | link | `WebhooksHelper.verifySignature`. |
| [standard-webhooks/standard-webhooks](https://github.com/standard-webhooks/standard-webhooks) | no | 2026-12-04 | Apache-2.0 | link | Spec used by Polar (`webhook-id/-timestamp/-signature`). |
| [stripe/smokescreen](https://github.com/stripe/smokescreen) | no | 2026-12-04 | MIT | link | Egress proxy that blocks bad URLs (Go). For heavier setups. |
| [stripe/stripe-node](https://github.com/stripe/stripe-node) | no | 2026-12-08 | MIT | link (identifier source) | `src/Webhooks.ts`: `DEFAULT_TOLERANCE: 300`, `constructEvent`, `constructEventAsync`, `constructEventWithoutVerification`. |
| [sullo/nikto](https://github.com/sullo/nikto) | no | 2026-11-15 | GPL-2.0 (code); database not redistributable | reject | Intrusive by design, and its test database may not be redistributed. |
| [supabase/splinter](https://github.com/supabase/splinter) | no | 2026-11-27 | PostgreSQL | link (reimplement ideas) | Live SQL only, so no use as a dependency. Cite lint names and remediation URLs. |
| [svix/svix-webhooks](https://github.com/svix/svix-webhooks) | no | 2026-12-08 | MIT | link | Webhooks service and verify libraries. |
| [TecharoHQ/anubis](https://github.com/TecharoHQ/anubis) | no | 2026-12-07 | MIT | link | Reverse proxy aimed at AI crawlers. Too heavy for a form fix. |
| [testssl/testssl.sh](https://github.com/testssl/testssl.sh) | no | 2026-12-08 | GPL-2.0 | link (server guide) | Bash only, and hosted platforms manage TLS for you. Useful on a server you run. |
| [tiagozip/cap](https://github.com/tiagozip/cap) | no | 2026-12-06 | NOASSERTION on GitHub; LICENSE file and README both say Apache-2.0 | adopt (recommend) | Self-hosted proof-of-work CAPTCHA, no dependencies by default. |
| [trailofbits/skills](https://github.com/trailofbits/skills) | no | 2026-12-02 | CC-BY-SA-4.0 | link only | CC-BY-SA is share-alike, so do not copy text into an MIT repo. Relevant plugins: insecure-defaults, supply-chain-risk-auditor, fp-check, agentic-actions-auditor, static-analysis (SARIF parsing), sharp-edges |
| [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) | no | 2026-12-08 | AGPL-3.0 | link only | AGPL, so never bundle. |
| [upstash/ratelimit-js](https://github.com/upstash/ratelimit-js) | no | 2026-11-30 | MIT | adopt (recommend) | Rate limiting for serverless runtimes. |
| [wpscanteam/wpscan](https://github.com/wpscanteam/wpscan) | no | 2026-12-07 | WPScan Public Source License | reject | Active scanning, needs Ruby, and its own licence is not free for commercial use. |
| [y-mehta/ssrf-req-filter](https://github.com/y-mehta/ssrf-req-filter) | no | 2026-08-04 | MIT | link | Blocks requests to local and private IPs. 22 stars. |
| [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) | no | 2026-04-02 | Apache-2.0 | reject | Python-only; last release 2024; by design "avoids … digging through all git history" |
| [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) | no | 2026-12-07 | Apache-2.0 | adopt (optional) | Passive scan of a live site with form submission switched off; active scan for local addresses only. |
| [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor) | no | 2026-12-08 | MIT | adopt | Audits local `.github/workflows` without network; directly relevant given the trivy-action tag hijack |

## Documents

Official pages used for the checks, the fix advice and the guides. Pages were read on 9 December 2026; providers change them, so follow the link rather than this summary.

- <https://ai.google.dev/gemini-api/docs/rate-limits>
- <https://aistudio.google.com/docs/billing>
- <https://code.claude.com/docs/en/plugins/create-marketplace.md>
- <https://code.claude.com/docs/en/plugins/create.md>
- <https://code.claude.com/docs/en/plugins/install.md>
- <https://code.claude.com/docs/en/plugins/marketplace-reference.md>
- <https://code.claude.com/docs/en/skills>
- <https://developer.paddle.com/webhooks/signature-verification>
- <https://developer.paypal.com/api/rest/webhooks/rest/>
- <https://developer.phonepe.com/payment-gateway/website-integration/standard-checkout/api-integration/api-reference/webhook>
- <https://developer.squareup.com/docs/webhooks/step3validate>
- <https://developers.cloudflare.com/turnstile/get-started/server-side-validation/>
- <https://developers.google.com/recaptcha/docs/verify>
- <https://developers.openai.com/api/docs/guides/rate-limits>
- <https://developers.openai.com/api/docs/guides/spend-limits>
- <https://docs.cloud.google.com/billing/docs/how-to/budgets-spend-caps>
- <https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles>
- <https://docs.github.com/en/actions/reference/runners/github-hosted-runners>
- <https://docs.github.com/en/actions/reference/security/secure-use>
- <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository>
- <https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection>
- <https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository>
- <https://docs.hcaptcha.com/>
- <https://docs.lemonsqueezy.com/help/webhooks/signing-requests>
- <https://docs.mollie.com/reference/webhooks>
- <https://docs.mollie.com/reference/webhooks-new>
- <https://docs.stripe.com/checkout/fulfillment.md?ui=full-page>
- <https://docs.stripe.com/disputes/prevention/card-testing>
- <https://docs.stripe.com/webhooks>
- <https://docs.waf.chaitin.com/en/GetStarted/Deploy>
- <https://egazette.gov.in/WriteReadData/2023/248045.pdf>
- <https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng>
- <https://firebase.google.com/docs/database/web/start>
- <https://firebase.google.com/docs/firestore/quickstart>
- <https://firebase.google.com/docs/firestore/security/insecure-rules>
- <https://firebase.google.com/docs/rules/insecure-rules>
- <https://firebase.google.com/docs/rules/unit-tests>
- <https://genai.owasp.org/llm-top-10/>
- <https://instamojo.zendesk.com/hc/en-us/articles/207816249>
- <https://platform.claude.com/docs/en/api/rate-limits>
- <https://platform.claude.com/docs/en/manage-claude/spend-limits-api>
- <https://polar.sh/docs/integrate/webhooks/delivery>
- <https://razorpay.com/docs/payments/server-integration/nodejs/integration-steps/>
- <https://razorpay.com/docs/webhooks/validate-test/>
- <https://sharp.pixelplumbing.com/api-output/>
- <https://supabase.com/docs/guides/api/api-keys>
- <https://supabase.com/docs/guides/database/postgres/row-level-security>
- <https://supabase.com/docs/guides/storage/buckets/fundamentals>
- <https://vercel.com/docs/botid>
- <https://www.cashfree.com/docs/payments/online/webhooks/signature-verification>
- <https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf>
- <https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf>
- <https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf>
- <https://www.pib.gov.in/PressReleasePage.aspx?PRID=2190655>
- <https://www.rfc-editor.org/info/rfc9116>
- <https://www.twilio.com/docs/verify/preventing-toll-fraud/sms-fraud-guard>
- <https://www.m3aawg.org/sites/default/files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf> (SPF, DKIM and DMARC practice; linked from email findings)
- <https://cheatsheetseries.owasp.org/> (linked from findings)
