# Before launch

A short list to go through with the user before a site goes public. Run the full audit first; this covers what it cannot.

## Code and data

- [ ] The audit's critical and high findings are fixed or knowingly accepted.
- [ ] Every endpoint that writes or sends was traced (SKILL.md step 3).
- [ ] No test keys, test users, debug routes or seed passwords in production.
- [ ] Database rules (row-level security, Firebase rules) on every table and bucket.
- [ ] Backups switched on, and one restored as a test.

## Accounts and dashboards

- [ ] Two-factor sign-in on the host, registrar, DNS, database, email, payment and AI accounts.
- [ ] Hard spending limits on AI and SMS providers; billing alerts on the host and database.
- [ ] Old and preview deployments protected or removed.
- [ ] Payment provider in live mode with its webhook signing secret set and fraud rules on.

## Domain and email

- [ ] SPF, DKIM and DMARC for the domain you send from; `v=spf1 -all` and DMARC `p=reject` on domains that send nothing.
- [ ] HTTPS everywhere, with a redirect from plain HTTP.
- [ ] `/.well-known/security.txt` with a contact and an expiry date.

## After launch

- [ ] Someone watches sign-ups, sends and spend for the first days.
- [ ] Error tracking or logs that someone reads.
- [ ] The audit is run again after big changes, or in CI (the template is `docs/ci-template.yml` in the security-spidey folder).

Passing this list does not make a site unhackable. It closes the common holes.
