# A secret key leaked

A key was committed, pasted, shown in a page, or found by a scanner. Never repeat the key's value; say where it is.

## 1. Rotate it first

Removing the key from the code does not help: anyone who saw it can still use it. Revoke or rotate it at the provider now, before cleaning anything up. Then update it everywhere it is used (host environment settings, CI secrets, other projects, teammates' local files) and redeploy.

If the key cannot be rotated quickly, limit it at the provider (lower its spending limit, narrow its permissions or allowed addresses) until it can.

## 2. Find out whether it was used

- The provider's usage and audit logs since the key appeared: unfamiliar requests, addresses, spend.
- For a database key: unexpected new users, changed rows, exports.
- For a cloud key: new machines, new users or keys, changed permissions, and every region, not only your usual one.
- For a payment key: refunds, transfers, payouts and webhook settings.

If it was used, treat it as an incident: tell the user plainly, and point them to the provider's support.

## 3. Clean the history (only if the repository is or will be public)

GitHub's guide uses git-filter-repo (2.47 or later) with `--sensitive-data-removal`. This rewrites history, needs a force push, and other people's clones and forks still hold the old copy, which is why rotation comes first. Do not run it without the user's go-ahead.

- Guide: <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository>
- Tool: <https://github.com/newren/git-filter-repo>

## 4. Stop the next one

- Keep keys in environment settings or a secrets store, never in code. Keep `.env` in `.gitignore`.
- Browser-visible variables (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`) must hold only keys meant to be public.
- GitHub push protection blocks known secret formats before they are pushed: on by default for your own pushes to public repositories on GitHub.com, and switchable per repository under Settings, Advanced Security. <https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection>
- Run this skill (it includes a secret scan) before each release, or in CI with the template in the security-spidey folder, `docs/ci-template.yml`.
