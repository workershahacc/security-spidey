# Closing a bot hole

## The one rule

Every request that writes data or sends email passes a gate the server verifies, on every branch. If a branch cannot run the check (a plain HTML form, an old client), refuse that branch.

## Server-side Turnstile check

A widget in the page protects nothing by itself. The server must verify the token, and must fail closed.

```js
export async function verifyTurnstile(secret, token, ip, expectedHost) {
  if (!secret) return false; // a lost setting must not open the form
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  const body = new URLSearchParams({ secret, response: token });
  if (ip) body.set('remoteip', ip);
  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body, signal: AbortSignal.timeout(5000) });
    const data = await res.json();
    return data.success === true && (!expectedHost || data.hostname === expectedHost);
  } catch {
    return false; // a check that could not run is not a pass
  }
}
```

Call it before the first database write. The same shape works for hCaptcha and reCAPTCHA. On Vercel, `checkBotId()` from `botid/server` fills the same role.

## Holes that look like protection

| Pattern | Why bots get through |
| --- | --- |
| A second body format (form post next to JSON) | The check runs on one, not the other |
| An old payload shape kept "for compatibility" | It predates the check |
| `if (!secret) return 'skipped'` | One lost setting opens everything |
| A limiter that allows the request when it errors | Failure becomes permission |
| Rate limit only | Bots rotate networks and post slowly |
| Honeypot field | Skipped by targeted scripts; browser autofill can trip it and lose real people |
| Refusing names like "Test" | The next request uses another name |
| Origin or Referer check | A script sets any header it likes |
| A database function or row rule open to visitors | A script calls the database with the public key and never loads your page |
| A sign-up route supplied by a library | There is no code of yours to put the check in; turn on the library's CAPTCHA |

## Email

If a visitor types the address that gets an email, your site can be used to flood that inbox. Keep the bot check in front of it, cap messages per address per day, and consider sending nothing until the person confirms.

Check what goes in the message too. A name or note typed into a public form should not appear in mail to an address nobody has proved is theirs: escaping stops markup, but mail apps still turn a bare web address into a link. Escape typed text in every other email.

A call that says "email someone about this record" must send once, whether or not the caller is signed in. Claim it in one statement before sending, and send only if a row came back:

```sql
insert into sent_notices (booking_id, kind) values ($1, $2)
on conflict do nothing
returning booking_id;
```

- Keep the marker where whoever can trigger the message cannot edit it, such as a table only the server can touch. A `notified_at` column on a row its owner may update can simply be cleared.
- Check the recipient too. If the owner of a record may rewrite the address on it, they can point your mail at anyone.
- If the send fails, delete the claim, so the message can be retried and is not recorded as delivered.

## Writes that go straight to a hosted database

Move the write behind a server function that verifies the bot token and then writes with the service key, and take the permission away from visitors (`revoke execute ... from anon`, or drop the insert rule). Leaving the direct path in place leaves the hole.

## At the edge, without a deploy (Cloudflare)

Security → WAF → Custom rules → Edit expression, action **Block**. This refuses anything but JSON on your signup paths. Put your own paths in, and first make sure your real forms send exactly `application/json`:

```text
(http.request.method eq "POST"
 and starts_with(http.request.uri.path, "/api/signup")
 and not any(http.request.headers["content-type"][*] eq "application/json"))
```

It only covers your own domain, not a `*.pages.dev` or `*.workers.dev` address, and a bot that sends JSON passes it. It buys time; the code fix closes the hole. Cloudflare rate limiting rules and Bot Fight Mode add further layers. Before Bot Fight Mode, list what calls the site from outside (scheduled jobs, webhooks): it can challenge those too.

## After the fix

- Close the old copies. Cloudflare Pages, Vercel and similar hosts keep earlier deployments online at their own addresses, still running the unfixed code with the settings they were built with. Require sign-in on those addresses (Cloudflare Pages: Settings → General → Enable access policy; Vercel: Deployment Protection) or delete the old deployments. A check enforced in the database holds for every copy.
- After deploying a function, call it. A successful upload does not show that it starts, and an import with no version can break the next deploy.
- Look at what already got in. Delete junk only with the owner's approval, after a backup.
- Check the email provider's logs for what was sent, and its bounce and complaint rates.
- Watch signups for a few days. Turnstile stops scripted posts, not a person or a paid solving service filling the form.
