# Communities: posts, profiles, messages, uploads

What an attacker wants: other people's accounts and private messages, a script that runs in every visitor's browser, an admin role, your server as a proxy, and a flood of spam accounts.

## Checked automatically

- User text shown as HTML without cleaning (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `|safe`, `<%-`, `{{{ }}}`, `set:html`).
- Updates that take the whole request body, and users setting their own role, plan, balance or verified flag.
- The server fetching any address a user gives (link previews, image imports).
- Uploads with no type or size check, photo location data kept.
- Sign-in cookies without HttpOnly, Secure or SameSite, in code and on the live site.
- Password guessing and resets with no limit, and replies that reveal which emails have an account.
- Records fetched by ID with no owner check (starting list).
- Sign-ups and posts with no bot gate (the bot-gate audit).

## Trace by hand

1. **Every place user text is shown**, including profile names, bios, link previews, notification emails and admin pages. Rendering as text (React's default `{value}`) is safe. Markdown is not safe by itself: clean its HTML output.
2. **Who may read and change each record**: posts, comments, direct messages, profiles, reports. Check the API, not the page: hiding a button does not stop a request.
3. **Password reset**: the token is random, single-use, expires soon, and is tied to one account; the reset link uses the site's own host, not the request's Host header.
4. **Account takeover through email change**: changing the email asks for the password or a confirmation to the old address.

## Fixes to recommend

- Clean HTML with DOMPurify in the browser or sanitize-html on the server (sanitize-html now lives in the apostrophecms/apostrophe repository). Better still, never store HTML: store text or Markdown and clean after rendering.
- Copy only the fields a user may change, by name, or validate against a schema (zod, ajv).
- Link previews: allow only http and https to public addresses, resolve the host and refuse private, loopback and link-local ranges, and do not follow redirects blindly.
- Uploads: check the real type from the first bytes with `file-type`, cap the size, re-encode images with `sharp` (it strips location data unless told to keep it), and serve uploads from a separate domain or as downloads.
- Sign-in limits: `express-rate-limit` for Express, `rate-limiter-flexible` with a shared store, or `@upstash/ratelimit` on serverless platforms. Limit per account and per network.
- Spam sign-ups: a server-verified bot check (Turnstile, hCaptcha, or self-hosted ALTCHA or Cap), email confirmation before posting, and the `disposable-email-domains` list (CC0) to refuse throwaway addresses.

## By hand

- A way to report and block users, and someone who reads the reports.
- Which storage buckets are public, and whether uploads are scanned or re-encoded.
