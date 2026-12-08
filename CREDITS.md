# Credits

security-spidey stands on these projects. Their authors did the hard part.

No source code, rules or documentation from them is copied into this repository. Scanners are downloaded from their official releases (or installed by you) and run unmodified; documents are linked. Where a check here was built from another project's ideas or published facts, the row says so, and the project is credited as its licence asks.

## Run by security-spidey

| Project | By | Licence | How it is used here |
| --- | --- | --- | --- |
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | Apache-2.0 | Optional. Run to scan dependencies, secrets and configuration; its vulnerability database is downloaded at run time |
| [betterleaks](https://github.com/betterleaks/betterleaks) | betterleaks contributors | MIT | Optional. Run as a second secret scan, with redaction on |
| [zizmor](https://github.com/zizmorcore/zizmor) | zizmor contributors | MIT | Optional. Run offline to check GitHub Actions workflows |
| [Semgrep](https://github.com/semgrep/semgrep) | Semgrep, Inc. | LGPL-2.1 (engine) | Optional. Run with the `p/default` registry rules, downloaded at run time under [Semgrep's rules licence](https://semgrep.dev/legal/rules-license/) |
| [ZAP](https://github.com/zaproxy/zaproxy) | ZAP team, Checkmarx | Apache-2.0 | Optional. Run to scan a live site passively, or a local one actively |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | Björn Kimminich and contributors | MIT | Practice target used to measure what the checks find (see `docs/coverage.md`); not shipped |

## Ideas and facts the built-in checks use

| Project | By | Licence | How it is used here |
| --- | --- | --- | --- |
| [Helmet](https://github.com/helmetjs/helmet) | Evan Hahn, Adam Baldwin and contributors | MIT | Its default header set is what the header check compares against; recommended for Express apps |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | ProjectDiscovery | MIT | Ideas for which forgotten files `--probe` asks for; no template is copied or run |
| [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | EdOverflow and contributors | CC BY 4.0 | Which hosting services are known for sub-domain takeover informed the DNS check's list; linked from each takeover finding |
| [splinter](https://github.com/supabase/splinter) | Supabase | PostgreSQL | Its lint ideas (row rules off, views that skip them, definer functions without a fixed search_path) were rebuilt to read migration files |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) | OWASP Foundation and contributors | CC BY-SA 4.0 | Linked from findings |
| [M3AAWG email authentication practices](https://www.m3aawg.org/) | M3AAWG | Linked only | Linked from email-record findings |

## Recommended in the guides (linked, not shipped)

| Project | Licence | Recommended for |
| --- | --- | --- |
| [ALTCHA](https://github.com/altcha-org/altcha) | MIT | Self-hosted bot check |
| [Cap](https://github.com/tiagozip/cap) | Apache-2.0 | Self-hosted bot check |
| [rate-limiter-flexible](https://github.com/animir/node-rate-limiter-flexible) | ISC | Limits with a shared store |
| [express-rate-limit](https://github.com/express-rate-limit/express-rate-limit) | MIT | Limits in Express |
| [@upstash/ratelimit](https://github.com/upstash/ratelimit-js) | MIT | Limits on serverless platforms |
| [DOMPurify](https://github.com/cure53/DOMPurify) | MPL-2.0 or Apache-2.0 | Cleaning HTML in the browser |
| [sanitize-html](https://github.com/apostrophecms/apostrophe) | MIT | Cleaning HTML on the server |
| [sharp](https://github.com/lovell/sharp) | Apache-2.0 | Re-encoding uploaded images |
| [file-type](https://github.com/sindresorhus/file-type) | MIT | Checking an upload's real type |
| [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) | CC0-1.0 | Refusing throwaway addresses |
| [request-filtering-agent](https://github.com/azu/request-filtering-agent) | MIT | Blocking requests to private addresses |
| [zod](https://github.com/colinhacks/zod), [ajv](https://github.com/ajv-validator/ajv) | MIT | Allow-listing request fields |
| [@firebase/rules-unit-testing](https://github.com/firebase/firebase-js-sdk) | Apache-2.0 | Testing Firebase rules |
| [git-filter-repo](https://github.com/newren/git-filter-repo) | MIT (most files) | Removing a leaked secret from history |
| [ssh-audit](https://github.com/jtesta/ssh-audit) | MIT | Checking a server's SSH settings |
| [Lynis](https://github.com/CISOfy/lynis) | GPL-3.0 | Server hardening audit (run by the user; linked only) |
| [testssl.sh](https://github.com/testssl/testssl.sh) | GPL-2.0 | Checking a server's TLS (run by the user; linked only) |
| [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) | MPL-2.0 | Server TLS settings |
| [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | Apache-2.0 | Referenced by the starting config in `server/crs` |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | MIT | Referenced by the starting config in `server/crowdsec` |
| [SafeLine](https://github.com/chaitin/SafeLine) | GPL-3.0 | Self-hosted firewall (linked only) |
| [garak](https://github.com/NVIDIA/garak), [promptfoo](https://github.com/promptfoo/promptfoo), [PyRIT](https://github.com/microsoft/PyRIT) | Apache-2.0, MIT, MIT | Testing a live AI model for prompt injection |

Every project that was considered, with the reason it was adopted, linked or rejected, is in [docs/sources.md](docs/sources.md).

Names and trademarks belong to their owners. This project is not affiliated with or endorsed by any of them.
