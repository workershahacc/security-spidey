# Fixing what the audit found

## Before changing anything

- Ask the user which findings to fix. Fix the worst first.
- Read the project's own style, tests and checks (`package.json` scripts, CI files). Running the project's install, build or test scripts runs its code: ask before the first time.

## For each fix

1. **Write a test that fails without the fix.** It shows the hole is real and stays closed. Use the project's own test framework; if there is none, a small `node --test` file.
2. **Change as little as possible**, in the project's style. Fix the cause (the missing check on the server), not the symptom (hiding a button).
3. **Run the test again** and see it pass, then run the project's own checks.
4. **Rerun the audit** on the project.

For bot holes, follow `fixing-bots.md`. For each kind of site, the matching reference has the usual fixes.

## Never

- Deploy, push, commit, delete data or change cloud settings without the user's go-ahead.
- Weaken or delete a test or check to make it pass.
- Repeat a secret's value. Say where it is.

## On Windows

- `npx`, `npm` and other `.cmd` tools cannot be started from Node with `spawn` or `execFile` without a shell (Node refuses since 2024). Run them through the shell the user uses, or call `node` with the tool's script path.
- Keep each file's existing line endings: a file with CRLF endings stays CRLF.
- Build paths with `path.join`, never with a hard-coded `/` or `\`.

## After the fix is deployed (by the user)

- Call the changed function or page: a successful upload does not prove it starts.
- Close old deployment copies, which still run the old code.
- See "After the fix" in `fixing-bots.md`.
