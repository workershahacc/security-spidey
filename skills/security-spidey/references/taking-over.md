# Taking over someone else's project

A freelancer, a former teammate or an agency built it, and now it is yours. Assume they still have access to everything until you have checked.

## 1. Run the full audit

Run it on the code and the live site, then trace every endpoint as SKILL.md says. Inherited projects often have test keys, debug routes, admin back doors and old copies of the site.

## 2. Take over every account

List each service the project uses (from `package.json`, environment variable names, DNS records and the README): host, domain registrar, DNS, database, email, payments, storage, analytics, error tracking, AI providers, app stores.

For each one:

- The account belongs to you or your organisation, not to the previous developer.
- Previous people removed, or their access reduced to what they still need.
- Two-factor sign-in on.
- Recovery email and phone are yours.

## 3. Rotate every secret

Every key, token, password and signing secret the previous people could have seen: environment settings, CI secrets, webhooks' signing secrets, database passwords, SSH keys on servers, OAuth client secrets. See `leaked-key.md` for the order (rotate, then update everywhere, then redeploy).

## 4. Look for what was left behind

- Old deployments and preview copies still online.
- Extra admin users in the app and the database.
- Webhooks, scheduled jobs and integrations that send data elsewhere.
- DNS records that point at services nobody uses any more (the DNS check flags names pointing at deleted hosting).
- GitHub: deploy keys, collaborators, Actions secrets, and installed apps.

## 5. Ask for what you cannot see

Ask the previous developer for a list of every service and account, any manual settings that are not in the code, and where backups are.
