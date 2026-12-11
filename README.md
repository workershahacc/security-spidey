# security-spidey

Two commands in [Claude Code](https://claude.com/claude-code): `/security-spidey` and `/spidey-review`. Each looks at a website or app you own and tells you, in plain words, what an attacker could do to it, worst first, and how to fix each one. Anything it could not check is listed as not checked.

It knows the holes each kind of site is known for: shops and payments, communities, portfolios and blogs, apps on Supabase or Firebase, apps that call a paid AI model, and (with fewer automatic checks) SaaS apps, booking sites, APIs and chat bots, rented servers, and WordPress or hosted builders. It also helps when something has gone wrong: a site under attack, a leaked key, a project you took over, or a vulnerability report from a stranger.

**No tool can make a site unhackable, and this one does not claim to.** It finds common, known holes. A clean report means those checks found nothing, not that nothing is there.

## Install

You need [Node.js](https://nodejs.org) 20 or newer, [Git](https://git-scm.com), and Claude Code.

Windows (PowerShell), one line at a time:

```powershell
git clone https://github.com/workershahacc/security-spidey "$HOME\security-spidey"
```

```powershell
node "$HOME\security-spidey\install.mjs"
```

macOS or Linux:

```bash
git clone https://github.com/workershahacc/security-spidey ~/security-spidey && node ~/security-spidey/install.mjs
```

The installer links both commands into `~/.claude/skills/` (or `$CLAUDE_CONFIG_DIR/skills`), as `security-spidey` and `spidey-review`. **Keep the cloned folder**: the links point to it.

### Optional scanners

Without any scanner the built-in checks still run, and the report lists what was skipped. To add the scanners that ship as one file (Trivy, betterleaks, zizmor):

```powershell
node "$HOME\security-spidey\install.mjs" --tools
```

It shows each download (a pinned release from the project's own GitHub page) and asks before downloading. Each file is checked against its published SHA-256 before use. Semgrep (needs Python) and ZAP (needs Java) are installed by hand; the installer prints how.

Check what is installed:

```powershell
node "$HOME\security-spidey\skills\security-spidey\scripts\spidey.mjs" doctor
```

### Update and uninstall

Update: run `git pull` in the cloned folder. The link already points there.

Uninstall: `node install.mjs --uninstall` in the cloned folder removes both links and the downloaded scanners, then you can delete the folder.

## Use

In Claude Code, from your project's folder:

```text
/security-spidey
/security-spidey https://your-site.example
/security-spidey "a key leaked, help"
```

Claude runs the checks, asks you to confirm what kind of site it is, reads the code behind every request that writes data or sends email or texts, and gives you the top three problems first. It offers to fix them; it asks first, writes a test that fails without the fix, and never commits, pushes or deploys for you.

To only see the problems, use `/spidey-review` instead:

```text
/spidey-review
/spidey-review https://your-site.example
```

It runs the same checks and the same reading of the code, lists every flaw with the change that would fix it, and changes nothing. At the end it asks which changes to make: all, some by number, or none.

Without Claude, the script runs the automatic checks on its own:

```powershell
node "$HOME\security-spidey\skills\security-spidey\scripts\spidey.mjs" . https://your-site.example
```

### Reading the report

The report is `.security-spidey/report.md` in your project. That folder ignores itself in git, so it does not get committed. It has:

- **Worst first**: the top three problems, what someone could do with each, and where.
- **What ran**: each check and whether it ran, was skipped or failed.
- **Endpoints that can write or send**: a starting list for Claude's trace.
- **Findings** by severity (critical, high, medium, low, info). Each says how sure it is (traced in the code, or a pattern match that needs a look), the fix, and how to confirm the fix.
- **Not checked**: scanners that were missing or failed, and dashboard and DNS settings the code cannot show. Treat those areas as unknown, not clean.

Exit code 1 means critical or high findings; 2 means a check did not run; 64 means the command itself was refused (a wrong option, a missing folder, or `--active` on an address that is not local).

## What it does and does not do

- **Your own sites only.** Scan code and sites you own or have written permission to test.
- **Live sites get passive, slow checks.** It reads pages and headers, never submits a form, never sends a POST, and stops after a small number of requests. `--probe` also asks for files nothing links to (`.env`, `.git`, backups) and sends a made-up Origin header; Claude asks you before using it, per project.
- **Attacking scans run against your own computer only** (`localhost`, `127.0.0.1`, `*.test`).
- **It cannot see dashboards.** Database rules made in the Supabase dashboard, Firebase rules actually deployed, payment and hosting settings: it lists what to check.
- **Pattern checks miss things and flag safe code.** Claude's trace of each endpoint settles each one, and still can miss what it was not shown.
- **It is not a firewall.** It finds and fixes; blocking traffic in real time is your host's job, or the server tools in `skills/security-spidey/server`.
- **Pull requests and CI.** `--changed origin/main` reports only findings in changed files. `docs/ci-template.yml` is a starting GitHub Actions workflow.

## Privacy and network use

- No telemetry. Nothing runs by itself, and the skill installs no hooks.
- It never runs your project's install, build or test scripts without asking.
- Network use: the live-site checks you ask for; DNS lookups for your domain's email records; Trivy downloads its vulnerability database, and refreshes it when it is out of date; Semgrep downloads its `p/default` rules from the Semgrep registry (with metrics off). Skip either with `--no-trivy` or `--no-semgrep`.

## Develop

```powershell
npm test
```

No dependencies. Set `SPIDEY_E2E=1` to also run the ZAP safety test, which proves a passive scan submits no form. The GitHub Actions workflow in `.github/workflows/test.yml` runs the tests on Windows, macOS and Linux, each with Node 20 and 24, on every push to main and every pull request. CI installs no scanners: the tests that call real scanners run only where those are installed, and the ZAP test only with `SPIDEY_E2E=1`.

What is covered, and against which standards (OWASP Top 10 2025, ASVS 5.0, API Top 10, LLM Top 10, automated threats), is in [docs/coverage.md](docs/coverage.md). Every outside project considered is in [docs/sources.md](docs/sources.md).

## License

[MIT](LICENSE) for this repository. Each tool keeps its own license; see [CREDITS.md](CREDITS.md).
