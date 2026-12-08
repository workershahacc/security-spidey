# Apps on Supabase or Firebase

With a hosted database, the public key in the page talks to the database directly. There is often no server code to read: the row rules, storage rules and public database functions are the doors.

## Checked automatically

- Secret keys in code that reaches the browser (`service_role`, `sb_secret_`, Firebase admin credentials), and a Supabase admin client created in browser code.
- Tables in migrations with no row-level security, rules that trust `user_metadata` (users can edit it), users who can change their own role or plan.
- Views that skip row rules (no `security_invoker = true`).
- Database functions with full rights (`security definer`) and no fixed `search_path`, or that build SQL from their arguments.
- Public storage buckets.
- Firebase rules still in test mode, `allow write: if true`, and Realtime Database rules open to anyone.
- Emails a public function can send again and again.

## What the automatic checks cannot see

Tables, policies and buckets made in the dashboard never appear in migration files, and Firebase rules in the files may differ from the rules deployed. Say so in the report, and ask the user to look.

## Trace by hand

1. **Every table the public key can reach.** For each, read the policies for select, insert, update and delete. `using (true)` on select publishes the whole table. Insert and update policies need `with check`, or users can write rows as someone else.
2. **Every function callable through the API** (`rpc`). Who can execute it (`grant execute ... to anon`)? A `security definer` function runs with its owner's rights and skips row rules: it must check `auth.uid()` itself.
3. **Sign-up.** The provider's own sign-up route is public. If the app does not need open sign-up, switch it off; otherwise switch on CAPTCHA protection and email confirmation.
4. **Storage.** Who can upload, to which paths, and what size and type.

## Fixes to recommend

- Turn on row-level security on every table in an exposed schema, then add the narrowest policies; `auth.uid() = user_id` is the usual owner rule.
- Keep roles and plans in a table users cannot write, or in `app_metadata` (only the server can set it). Never in `user_metadata`.
- Views: `with (security_invoker = true)` on Postgres 15 and later.
- Definer functions: `set search_path = ''` and full schema names; use `format()` with `%L` and `%I`, never glued strings.
- Firebase: start from `allow read, write: if false;` and open each path for `request.auth.uid == userId`. Test rules with the emulator and `@firebase/rules-unit-testing`. Turn on App Check.
- Supabase's own linter lists the same problems on the live database: Database, Advisors, in the dashboard (the lint names come from supabase/splinter).

## Links

- Row-level security: <https://supabase.com/docs/guides/database/postgres/row-level-security>
- API keys: <https://supabase.com/docs/guides/api/api-keys>
- Firebase insecure rules: <https://firebase.google.com/docs/rules/insecure-rules>
- Rules unit tests: <https://firebase.google.com/docs/rules/unit-tests>
