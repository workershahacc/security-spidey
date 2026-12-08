# SaaS apps and dashboards with several customers

The worst thing that can happen to a multi-customer app is one customer seeing another's data. This kind gets a guide and a trace; the automatic checks give only a starting list.

## Checked automatically

- Records fetched by ID with no owner check, admin routes with no login seen (a starting list from names).
- Users who can set their own role, plan or balance; updates that take the whole request body.
- Sign-in cookies, password guessing, account-revealing replies (as for communities).
- On a hosted database: tables without row rules, and rules that trust data users can edit.

## Trace by hand

1. **Every query filters by the customer.** Pick each table with an `org_id`, `team_id`, `tenant_id` or `workspace_id`. For each read and write, follow where that ID comes from: it must come from the signed-in session, never from the request body, path or query. Then check that the record's own ID is looked up together with it.
2. **Every list, search, export and count** also filters by the customer. These are easy to miss.
3. **Roles inside a customer.** Can a member invite an admin, change their own role, or remove the owner? Can a removed member's sessions and API keys still be used?
4. **Invites.** Single-use tokens that expire, tied to the invited email; accepting one cannot move an existing user out of their organisation.
5. **API keys.** Stored hashed, shown once, scoped to one customer, and revocable.
6. **Sign-in with Google, GitHub and others (OAuth), by hand.** Check that the `state` value is checked, that redirect addresses are a fixed list, and that an email from the provider is trusted only if the provider marks it verified. Linking an account by email alone lets someone take over an account.
7. **Billing.** Plan changes come from the payment provider's signed webhook, not from the browser (see `shop.md`).

## Fixes to recommend

- One helper that every query goes through and that always adds the customer filter, or row-level security on the database.
- A test per resource: user A in organisation 1 asks for organisation 2's record, and must get 404 or 403.
