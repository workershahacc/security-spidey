# WordPress and hosted builders (Shopify, Wix, Webflow, Squarespace)

Here most of the code is someone else's: the platform, the theme and the plugins or apps. The holes are usually an old plugin, a weak admin account, or a setting. This kind gets a guide and a trace; few of these steps can be checked from the code.

## Checked automatically

- In theme and plugin code you have: secrets, dependencies with known holes (Trivy), and the code checks that apply to PHP and JavaScript.
- On the live site: headers, HTTPS, exposed files, and with `--probe`, copies of `wp-config.php`, backups and `.git`.

This skill never runs an active WordPress scanner (such as WPScan) against a live site.

## WordPress (By hand)

1. **Updates.** WordPress core, every plugin and every theme up to date, with automatic updates on where you can. Delete plugins and themes you do not use: deactivated code can still be reached.
2. **Admin accounts.** Two-factor sign-in for every admin, no shared logins, no account named `admin`, and only the people who need admin have it.
3. **Sign-in attacks.** Limit sign-in attempts (a security plugin or your host's firewall), and switch off XML-RPC if nothing uses it.
4. **Files.** `DISALLOW_FILE_EDIT` set to `true` in `wp-config.php`, so a stolen admin account cannot edit PHP from the dashboard. No backups or `wp-config` copies in the web folder.
5. **Forms.** Contact, comment and registration forms need a server-verified bot check; registration off if you do not need it.
6. **Known holes.** Check each plugin's version against a vulnerability database (WPScan's or Patchstack's website), by hand.

## Shopify, Wix, Webflow, Squarespace (By hand)

1. **Staff accounts.** Two-factor sign-in for everyone, the fewest people with full rights, and remove staff who left.
2. **Apps and integrations.** Remove the ones you do not use; for the rest, check what data each may read.
3. **Custom code.** Scripts pasted into the head or footer run on every page: check where each comes from, and whether it is still needed.
4. **Forms and checkout.** Turn on the platform's spam protection for forms.
5. **Domain.** Registrar account with two-factor sign-in and auto-renew; SPF and DMARC if you send email from the domain.
