# security-spidey

A security check for websites and apps you own, run from [Claude Code](https://claude.com/claude-code).

It adds two commands, `/security-spidey` and `/spidey-review`. Each one looks at your project and your live site, then tells you in plain words what an attacker could do to it, worst first, and how to fix each problem. Anything it could not check is listed as not checked, never as safe.

> **No tool can make a site unhackable, and this one does not claim to.** It finds common, known holes. A clean report means those checks found nothing, not that nothing is there.

- [What it covers](#what-it-covers)
- [Install](#install)
- [Use](#use)
- [Reading the report](#reading-the-report)
- [Command-line options](#command-line-options)
- [What it does and does not do](#what-it-does-and-does-not-do)
- [Privacy and network use](#privacy-and-network-use)
- [Develop](#develop)
- [License](#license)

## What it covers

It knows the holes each kind of site is known for:

| Kind of site | Depth |
| --- | --- |
| Shops and payments | Automatic checks plus a guide |
| Communities (posts, comments, uploads, profiles) | Automatic checks plus a guide |
| Portfolios and blogs | Automatic checks plus a guide |
| Apps on Supabase or Firebase | Automatic checks plus a guide |
| Apps that call a paid AI model | Automatic checks plus a guide |
| SaaS apps, booking sites, APIs and chat bots, rented servers, WordPress and hosted builders | Fewer automatic checks; mostly the guide and Claude's trace |

It also helps when something has gone wrong: a site under attack, a leaked key, a project you took over, or a vulnerability report from a stranger.

On every run it looks for public requests that bots can abuse (forms, sign-ups, and APIs that write data or send email or texts), scans code, dependencies, secrets and GitHub Actions workflows, and checks the live site's headers, cookies, scripts and email (DNS) records.

What is covered, and against which standards (OWASP Top 10 2025, ASVS 5.0, API Security Top 10, LLM Top 10, automated threats), is in [docs/coverage.md](docs/coverage.md).

## Install

You need [Node.js](https://nodejs.org) 20 or newer, [Git](https://git-scm.com) and Claude Code. There are no npm dependencies.

**macOS or Linux**

```bash
git clone https://github.com/workershahacc/security-spidey ~/security-spidey && node ~/security-spidey/install.mjs
```

**Windows (PowerShell)**, one line at a time:

```powershell
git clone https://github.com/workershahacc/security-spidey "$HOME\security-spidey"
```

```powershell
node "$HOME\security-spidey\install.mjs"
```

The installer links both commands into `~/.claude/skills/` (or `$CLAUDE_CONFIG_DIR/skills`) as `security-spidey` and `spidey-review`. **Keep the cloned folder**: the links point to it. If a folder with either name is already there and was not made by this installer, it stops and changes nothing.

### Optional scanners

The built-in checks run with Node alone, and the report lists anything that was skipped. To add the scanners that ship as a single file (Trivy, betterleaks, zizmor):

```bash
node ~/security-spidey/install.mjs --tools
```

```powershell
node "$HOME\security-spidey\install.mjs" --tools
```

It shows each download (a pinned release from the project's own GitHub page) and asks before downloading; add `--yes` to skip the question. Each file is checked against its published SHA-256 before use. Semgrep (needs Python) and ZAP (needs Java) are installed by hand, and the installer prints how.

To see what is installed:

```bash
node ~/security-spidey/skills/security-spidey/scripts/spidey.mjs doctor
```

```powershell
node "$HOME\security-spidey\skills\security-spidey\scripts\spidey.mjs" doctor
```

### Update and uninstall

- **Update:** run `git pull` in the cloned folder. The links already point there.
- **Uninstall:** run `node install.mjs --uninstall` in the cloned folder. It removes both links and the downloaded scanners (never a folder it did not make), then you can delete the cloned folder.

## Use

In Claude Code, from your project's folder:

```text
/security-spidey
/security-spidey https://your-site.example
/security-spidey "a key leaked, help"
```

Claude runs the checks, asks you to confirm what kind of site it is, reads the code behind every request that writes data or sends email or texts, and gives you the top three problems first. It offers to fix them. Before each fix it asks you and writes a test that fails without the fix, and it never commits, pushes or deploys for you.

To only see the problems, use `/spidey-review`:

```text
/spidey-review
/spidey-review https://your-site.example
```

It runs the same checks and the same reading of the code, lists every flaw with the change that would fix it, and changes nothing. At the end it asks which changes to make: all, some by number, or none.

### Without Claude

The script runs the automatic checks on its own (without Claude's trace of the code):

```bash
node ~/security-spidey/skills/security-spidey/scripts/spidey.mjs . https://your-site.example
```

```powershell
node "$HOME\security-spidey\skills\security-spidey\scripts\spidey.mjs" . https://your-site.example
```

## Reading the report

The report is written to `.security-spidey/report.md` in your project. That folder carries its own `.gitignore`, so it never gets committed. It has:

- **Worst first:** the top three problems, what someone could do with each, and where.
- **What ran:** each check, and whether it ran, was skipped or failed.
- **Endpoints that can write or send:** a starting list for Claude's trace.
- **Findings** by severity (critical, high, medium, low, info). Each says how sure it is (traced in the code, or a pattern match that needs a look), the fix, and how to confirm the fix.
- **Not checked:** scanners that were missing or failed, and dashboard and DNS settings the code cannot show. Treat those areas as unknown, not clean.

## Command-line options

```text
node spidey.mjs [project folder ...] [https://site-you-own ...] [options]
```

With no target, the current folder is scanned.

| Option | What it does |
| --- | --- |
| `--no-trivy` | Skip the dependency, secret and misconfiguration scan |
| `--no-semgrep` | Skip the code pattern scan |
| `--no-betterleaks` | Skip the second secret scan |
| `--no-zizmor` | Skip the GitHub Actions workflow scan |
| `--no-zap` | Skip the ZAP scan of live sites |
| `--active` | ZAP active scan; local addresses only (`localhost`, `127.0.0.1`, `*.test`) |
| `--probe` | Also ask a live site for files nothing links to (`.env`, `.git`, backups) and send a made-up Origin header; only for a site that is yours |
| `--changed <ref>` | Report only findings in files changed since `<ref>` (for pull requests) |
| `--kind <list>` | Set what the project is when the guess is wrong: `shop`, `community`, `portfolio`, `ai`, `saas`, `booking`, `api`, `server`, `wordpress` |
| `--out <dir>` | Where to write the report (default: `<first project>/.security-spidey`) |
| `doctor` | Show which tools are installed |
| `install <tool>` | Download a pinned, checksum-verified copy of one scanner |
| `uninstall` | Remove the copies `install` downloaded |

| Exit code | Meaning |
| --- | --- |
| `0` | No critical or high findings, and every check ran |
| `1` | Critical or high findings |
| `2` | A check did not run |
| `64` | The command was refused: a wrong option, a missing folder, or `--active` on an address that is not local |

For pull requests, [docs/ci-template.yml](docs/ci-template.yml) is a starting GitHub Actions workflow that runs with `--changed`.

## What it does and does not do

- **Your own sites only.** Scan code and sites you own or have written permission to test.
- **Live sites get passive, slow checks.** It reads pages and headers, never submits a form, never sends a POST, and stops after a small number of requests. `--probe` goes a little further, and Claude asks you before using it, per project.
- **Attacking scans run against your own computer only** (`localhost`, `127.0.0.1`, `*.test`). The script refuses any other address before sending a single request.
- **It cannot see dashboards.** Database rules made in the Supabase dashboard, Firebase rules that are actually deployed, payment and hosting settings: it lists what to check by hand.
- **Pattern checks miss things and flag safe code.** Claude's trace of each endpoint settles each one, and can still miss what it was not shown.
- **It is not a firewall.** It finds and fixes; blocking traffic in real time is your host's job. For servers you run yourself, [skills/security-spidey/server](skills/security-spidey/server/README.md) has untested starting-point configs for CrowdSec and the OWASP Core Rule Set.

## Privacy and network use

- No telemetry. Nothing runs by itself, and the skill installs no hooks.
- It never runs your project's install, build or test scripts without asking.
- Network use is limited to: the live-site checks you ask for; DNS lookups for your domain's email records; Trivy downloading its vulnerability database (and refreshing it when it is out of date); and Semgrep downloading its `p/default` rules from the Semgrep registry, with metrics off. Skip either scanner with `--no-trivy` or `--no-semgrep`.

## Develop

```bash
npm test
```

Set `SPIDEY_E2E=1` to also run the ZAP safety test, which proves a passive scan submits no form.

GitHub Actions ([.github/workflows/test.yml](.github/workflows/test.yml)) runs the tests on Windows, macOS and Linux, each with Node 20 and 24, on every push to `main` and every pull request. CI installs no scanners: the tests that call real scanners run only where those are installed, and the ZAP test only with `SPIDEY_E2E=1`.

```text
install.mjs                  installer for both commands and the optional scanners
skills/security-spidey/      the /security-spidey skill
  SKILL.md                   what Claude does, step by step
  references/                a guide for each kind of site and each situation
  scripts/spidey.mjs         the automatic checks (Node, no dependencies)
  server/                    starting-point configs for servers you run yourself
skills/spidey-review/        the review-only /spidey-review skill
docs/                        coverage, sources and a CI template
tests/                       node:test suite and fixture projects
```

Every outside project that was considered is in [docs/sources.md](docs/sources.md).

## License

[MIT](LICENSE) for this repository. Each tool it runs keeps its own license; see [CREDITS.md](CREDITS.md).
