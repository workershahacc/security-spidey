# APIs, mobile app backends, chat bots and webhooks

An API has no page to hide behind: every route is public to anyone who reads the app's traffic. A bot or webhook endpoint accepts messages from a platform, and from anyone who pretends to be that platform. This kind gets a guide and a trace, plus the checks below.

## Checked automatically

- Records fetched by ID without an owner check, admin routes with no login seen, users who can set their own role, whole-body updates.
- Payment webhooks with the signature check off or no time limit; Telegram webhooks that do not check the secret token.
- Callers from outside (webhooks, scheduled jobs) listed, so edge bot filtering can let them through.
- Express apps without Helmet; password guessing without limits.

## Trace by hand (API)

1. **Every route, from the router, not from the app's screens.** A mobile app hides buttons, but the API answers anyone. For each route: who may call it, and does it check that the record belongs to the caller?
2. **What each response contains.** Return only the fields the screen needs; no password hashes, tokens, other users' emails or internal flags.
3. **Limits.** Page sizes have a ceiling; expensive routes (search, export, AI, email) have per-user limits.
4. **Tokens.** JWTs are verified with a fixed algorithm and a secret or key the server holds; `alg: none` and unsigned tokens are refused; tokens expire.
5. **CORS.** Only your own front-end origins; never echo the caller's origin together with credentials.

## Trace by hand (bots and webhooks)

1. **Each incoming endpoint proves the sender.**
   - Telegram: set `secret_token` when calling `setWebhook`, and compare the `X-Telegram-Bot-Api-Secret-Token` header.
   - Discord interactions: verify the Ed25519 signature with the application's public key.
   - WhatsApp Cloud API (Meta): verify `X-Hub-Signature-256` with the app secret over the raw body.
   - Others: the provider's signing scheme (many follow Standard Webhooks: `webhook-id`, `webhook-timestamp`, `webhook-signature`).
2. **Commands that act.** Bot commands that write, send or spend check who sent them (a user ID allow-list for admin commands).
3. **Replays.** Store processed message or event IDs, and refuse ones older than a few minutes.

## Fixes to recommend

- Helmet for Express headers; `express-rate-limit` or `rate-limiter-flexible` for limits.
- Compare signatures with a constant-time comparison (`crypto.timingSafeEqual`), over the raw body.
- OWASP API Security Top 10 for background: <https://owasp.org/API-Security/>.
