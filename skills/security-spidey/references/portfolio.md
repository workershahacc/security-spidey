# Portfolios, blogs and landing pages

A small site still has things worth taking: secrets left in the published folder, a contact form that sends email as you, your domain's name on scam email, and your visitors' trust if a script you load is swapped.

## Checked automatically

- `.env` files, backups, database dumps and source maps in the folder the host publishes; a repository root served as the website; source maps switched on for production.
- A contact form or newsletter sign-up with no bot gate (the bot-gate audit), and stranger-typed text placed into email sent from your address.
- On the live site: security headers, HTTPS redirect, scripts from other sites without an integrity hash, plain-HTTP files and forms, security.txt, source maps that can be downloaded.
- With `--probe`: `.env`, `.git`, backups and `wp-config.php` copies that nothing links to.
- In DNS: SPF, DMARC and common DKIM names for the domain you send from, and names that point at a hosting account that no longer exists.

## Trace by hand

1. **What the host actually publishes.** With no build step, everything beside `index.html` is public, including notes, SQL and `.gitignore`. A direct upload (`wrangler pages deploy .`, drag and drop) also publishes files that git ignores.
2. **The contact form's email.** Who receives it (always you, never an address typed in the form), and whether the visitor's words go into a message sent to anyone else.

## Fixes to recommend

- Put the site in its own folder (`public/`, `site/`, `dist/`) and point the host at that folder.
- Contact forms: a server-verified bot check, a per-network limit, and mail sent only to yourself with the visitor's address in Reply-To.
- Domains that send no email: `v=spf1 -all` and a DMARC record with `p=reject`, so nobody can send mail as you.
- security.txt: generate one at securitytxt.org (RFC 9116).

## By hand

- SPF and DMARC at your DNS provider, DKIM switched on at your email provider.
- Domain auto-renew on, and the registrar account protected with two-factor sign-in.
- Old and preview deployments on your host (see the report's platform notes).
