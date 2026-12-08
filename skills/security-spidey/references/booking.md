# Bookings, waitlists, events and newsletters

These sites send a lot of email and text messages, and take public sign-ups by design. Attackers use them to flood strangers' inboxes and phones from your account (and on your bill), to fill every slot with fake bookings, and to read other people's bookings. This kind gets a guide and a trace, plus the bot-gate audit.

## Checked automatically

- Public requests that write or send email or text messages with no server-verified bot check, login or signed token (the bot-gate audit, which also lists what it found as "Email or SMS").
- Emails that can be sent again by repeating a request; stranger-typed text inside email sent as you.
- Records fetched by ID with no owner check (someone else's booking by changing a number).
- Reset or code requests with no limit.

## Trace by hand

1. **Who receives each message.** If a caller can choose the address or phone number, every send needs a gate a script cannot pass, and a limit per recipient.
2. **Text messages cost money per send.** Attackers trigger SMS to premium numbers they own and share the fees (toll fraud, also called SMS pumping). Allow only the countries you serve, limit per number and per network, and switch on the provider's fraud protection.
3. **Slot hoarding.** Can one person hold every slot? Unconfirmed bookings should expire, with a limit per account or per contact.
4. **Booking links.** Links in confirmation emails (cancel, change) carry a long random token, not a sequential ID.
5. **Newsletters.** Double opt-in: the address confirms before it gets anything else. The confirmation email contains no text the visitor typed.

## Fixes to recommend

- A server-verified bot check (Turnstile, hCaptcha, or self-hosted ALTCHA or Cap) on every public send.
- Mark each notification as sent in the same statement that claims it (`update ... set sent_at = now() where id = $1 and sent_at is null returning ...`), so a repeated request sends nothing.
- SMS fraud protection: Twilio Verify Fraud Guard and geo permissions, <https://www.twilio.com/docs/verify/preventing-toll-fraud/sms-fraud-guard>; other providers have similar settings.

See `fixing-bots.md` for the bot-check code and the edge rule.
