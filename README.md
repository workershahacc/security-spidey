# security-spidey

One command, `/security-spidey`, in [Claude Code](https://claude.com/claude-code): find the ways bots and attackers can abuse a project or website you own, and fix them.

It started with bots filling a signup form through a path that skipped the bot check. So its first job is the thing scanners miss: **every request that can write data or send email, and what stands in front of it.**

## What one run does

| Step | Powered by | Looks for |
| --- | --- | --- |
| Bot-gate audit | built in | Public writes and emails with no check; checks that only some requests pass; widgets never verified on the server; Supabase rules and functions open to visitors; library sign-ups that email without a CAPTCHA |
| Trace and fix | Claude, following [`SKILL.md`](skills/security-spidey/SKILL.md) | Every branch of every such endpoint |
| Dependencies, secrets, config | [Trivy](https://github.com/aquasecurity/trivy) | Known vulnerabilities, committed secrets, misconfiguration |
| Code patterns | [Semgrep](https://github.com/semgrep/semgrep) | Injection, XSS and other risky code |
| Live headers | [Helmet](https://github.com/helmetjs/helmet)'s defaults | Missing security headers, no HTTPS redirect |
| Live scan | [ZAP](https://github.com/zaproxy/zaproxy) | Passive findings on your running site |
| Guidance | [OWASP Cheat Sheets](https://github.com/OWASP/CheatSheetSeries) | A link on every finding |
| Server protection | [CrowdSec](https://github.com/crowdsecurity/crowdsec), [SafeLine](https://github.com/chaitin/SafeLine), [Core Rule Set](https://github.com/coreruleset/coreruleset) | Starting configs for servers you run yourself |

Nothing from these projects is copied into this repository. The tools are installed separately and run as they are. See [CREDITS.md](CREDITS.md).

## Install

Needs [Node.js](https://nodejs.org) 20 or newer.

```powershell
.\install.ps1 -WithTools
```

That links the skill into `~/.claude/skills/security-spidey` and installs Trivy, Semgrep, ZAP and a Java runtime. Leave out `-WithTools` to link only. On macOS or Linux run `./install.sh` and install the scanners with your package manager (this path is untested).

Check what is available:

```powershell
node skills/security-spidey/scripts/spidey.mjs doctor
```

## Use

In Claude Code, from a project folder:

```text
/security-spidey
/security-spidey https://your-site.example
/security-spidey C:\code\site-one C:\code\site-two
```

Without Claude, the script still runs the automated checks:

```powershell
node skills/security-spidey/scripts/spidey.mjs . https://your-site.example
```

The report lands in `.security-spidey/report.md`, which ignores itself in git. Exit code 1 means critical or high findings, 2 means a check did not run.

## What it will not do

- **It never submits your forms.** The live scan follows links only. An active (attacking) scan is allowed against local addresses alone.
- **It cannot promise no bot will ever get through.** A bot check stops scripted requests, not a person or a paid solving service.
- **The audit is a starting list.** It reads code with patterns, so it can miss endpoints in unusual setups and can flag safe ones. The trace in `SKILL.md` is what settles each.
- **It is not a firewall.** It finds and fixes. Blocking traffic in real time is the job of your platform's firewall, or of the server tools above.

Scan only what you own or have written permission to test.

## Develop

```powershell
npm test
```

No dependencies. Set `SPIDEY_E2E=1` to also run the ZAP safety test, which proves a passive scan submits no form.

## License

[MIT](LICENSE) for this repository. Each tool keeps its own license.
