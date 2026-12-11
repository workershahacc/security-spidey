---
name: spidey-review
description: Security review only. Runs the same checks and trace as security-spidey on a project or website you own, lists every flaw worst first with the change that would fix it, and changes nothing until the user says which changes to make. Use for "spidey-review", "review my site's security", "just tell me what is wrong", "audit without changing anything".
argument-hint: "[project folder ...] [https://your-site ...]"
---

# spidey-review

Targets from the user: $ARGUMENTS

This is the review-only form of security-spidey. It finds and explains; it does not fix until the user answers.

## Until the user answers, change nothing

- Do not edit, create or delete files in the project. The only files written are the report the script puts in `.security-spidey/`, which carries its own `.gitignore` so git never picks it up.
- Do not install anything, run the project's install, build or test scripts, commit, push or deploy.
- Ask before `--probe`, as security-spidey does.

## 1. Run the review

Read `${CLAUDE_SKILL_DIR}/../security-spidey/SKILL.md` and follow its **Rules and steps 1 to 5**: pick the guide, run the checks, confirm the kind of site, trace every endpoint, and report. Its scripts and guides are in `${CLAUDE_SKILL_DIR}/../security-spidey/`. Skip its step 6 (Fix).

## 2. Propose the changes

After the report, list the changes that would close each flaw, numbered, worst first:

- **What** changes, in plain words, and in which file.
- **Why**: the flaw it closes, by its number in the report.
- **How it would be proved**: the test that fails today and would pass after the change.
- What only the user can do (dashboard settings, DNS, rotating a key) goes in a separate list: those are not changes Claude makes.

## 3. Ask

End with one question: which changes to make (all of them, some by number, or none).

- **None:** stop. Nothing was changed.
- **All or some:** make only those, following `${CLAUDE_SKILL_DIR}/../security-spidey/references/fixing.md` (a failing test first, a small change, the project's own checks, then the review again). Running the project's scripts still needs the user's go-ahead the first time. Committing, pushing and deploying stay with the user.
