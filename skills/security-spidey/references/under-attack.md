# The site is being abused right now

Spam sign-ups, a flood of email, a bill climbing, a form hammered by a script. Stop the bleeding first, then find the hole, then fix it.

## 1. Stop it at the edge (minutes, no deploy)

- **Cloudflare:** a WAF custom rule on the abused path, a rate limiting rule, or Under Attack Mode for the whole site. The custom rule in `fixing-bots.md` refuses anything but JSON on sign-up paths.
- **Vercel:** Firewall, then a custom rule or Attack Challenge Mode.
- **Netlify and others:** the host's firewall or rate limiting, if it has one; otherwise take the abused form offline (a feature flag or a quick deploy that returns 503 on that path).
- **The provider being abused:** pause sending at the email or SMS provider, rotate the AI key or lower its spending limit, switch off public sign-up in the Supabase or Firebase dashboard.

Before turning on broad bot filtering, list what calls the site from outside (payment and chat webhooks, scheduled jobs): it can block those too. The report lists the callers this run found.

These are the user's settings: describe the change and let the user make it, or make it only with their go-ahead.

## 2. Keep the evidence

Before deleting anything, ask the user to export or note:

- Times, paths, request counts, and the networks the requests came from (the host's analytics or logs).
- A few sample bad rows, with their creation times.
- The email or SMS provider's send log, bounce and complaint rates.

Logs on many hosts are kept only for hours or days.

## 3. Find the hole

Run the full audit and trace the abused endpoint (SKILL.md step 3). Look for every branch that skips the check: another content type, an old payload version, a missing secret, an error path.

## 4. Fix, then clean up

- Fix with `fixing-bots.md`: a server-verified gate on every branch, a test that fails without it.
- Close old deployment copies, which still run the unfixed code.
- Delete junk rows only with the user's approval, after a backup.
- Ask the email provider to review the account if the domain's reputation was hit; warn real people who got the junk if the user wants to.
- Keep the edge rule until the fix has been deployed and watched for a few days.
