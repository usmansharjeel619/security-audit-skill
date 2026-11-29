# Fix phase

Start only after the report exists and the owner has seen the summary. Fixing is changing someone's project: be
careful, small and reversible.

## Preconditions

- `git status` clean or the dirty files are yours; no other agent has claimed the files (check the project's task
  tracker/AGENTS.md if there is one). Work on a branch or a separate worktree when possible.
- Tests run and pass **before** you start (record the baseline commit and results; note pre-existing failures).
- Approval matrix:

| Change | Approval |
|---|---|
| Small code fix with a test, no behaviour change for legitimate users | go ahead, report after |
| Risky change (large refactor; rewrite of authentication, authorisation, cryptography or payment code), even if nothing visible changes | ask the owner first |
| Behaviour change visible to users (new limits, stricter validation, removed endpoint, forced re-login) | ask the owner first |
| Database migration, data deletion or rewrite, key rotation, secret change, dependency major upgrade | ask first; back up first |
| Server/infrastructure change, firewall, DNS, cloud IAM, CI secrets, branch protection | **owner action** or explicit approval; provide exact steps |
| Git history rewrite, force push, deploy, publish, release, spending money | explicit approval each time |
| Rotating a leaked credential | owner/operator action: give the steps; verify the old one is dead afterwards |

## Loop (for each confirmed finding)

1. **Pick** the next finding: Critical and High first, then the cheapest strong link that breaks a chain, then quick
   wins. Group findings that share one root cause.
2. **Write the failing reproduction test first** (`42-safe-verification.md`, `templates/verification-test.md`; more
   shapes in `templates/regression-test-patterns.md`). Run it and read the failure: it must fail because the security
   property is broken, not because of setup. For configuration findings, write the check that fails now. If you cannot
   reproduce it, lower the confidence and say so; a precautionary fix stays `Fixed (unverified)`.
3. **Apply the smallest correct fix.** Fix the cause, not the symptom (parameterise, do not blocklist). Prefer a shared
   helper or middleware over per-site patches. Keep public behaviour the same unless the approval matrix says otherwise.
   Do not reformat unrelated code, upgrade unrelated packages or refactor beyond need.
4. **Run the new test, then the full suite,** type-check and lint. Fix what you broke. Never weaken, skip or delete an
   existing test to get a pass without telling the owner why.
5. **Attack it again.** Re-run the playbook entry (`40-attacker-playbook.md`) for that technique against the fixed code,
   including each item under *Variants*, and search for sibling instances of the same pattern. Add test cases for the
   variants. Anything new joins this finding or becomes its own.
6. **Re-check chains** that used the finding, including another way to obtain the same capability (`41`), and re-run the
   scanner that found it.
7. **Record** it now, not at the end: finding status (`Fixed (unverified)` until verified on the real environment, then
   `Fixed and verified`), files, test name, variants checked, commit id; update the report and `templates/fix-log.md`.
8. **Commit** per finding (message: `security: <ID> <short description>`; what and why, no exploit detail beyond need,
   no secrets) only when the owner has asked for commits; never push without approval. In a public repository, agree
   with the owner when fix and test become public and how installed users get the update.

## Batching

One finding at a time is the default. Findings may be fixed as one batch only when **every** one of them:

- is Low or Info, or a Medium whose fix is purely mechanical (a missing header, pinning an action);
- changes no behaviour for legitimate users;
- needs no approval under the matrix above: no data, schema, migration, secret, key, server, cloud or CI permission
  change, and nothing outward-facing;
- is independent of the others and has its own test or check and its own fix-log row.

Run the full suite after the batch. If anything fails, split it and go one at a time. Never batch Critical or High
findings, or changes to authentication, authorisation, cryptography or payments.

## Ask the owner first

Stop and ask, giving the options and their risks, before: a risky or large change, a data migration or deletion,
rotating or replacing a key or secret, a server, infrastructure, cloud or CI setting change, and anything outward-facing.
An approval covers the change described, once; a different change needs a new question. While waiting, continue with
fixes that do not depend on the answer.

## Rules

- **No secrets in commits, tests or fixtures.** Use obviously fake values.
- **Never delete the evidence:** do not fix a leaked secret by deleting the file and calling it done: rotate, then clean; keep the report entry.
- **Keep fixes backward compatible** where clients you do not control exist (published mobile apps): old app versions will keep calling old endpoints; plan deprecation, minimum-version checks, and server-side enforcement before client changes.
- **Fix at the right layer:** authorisation in the server and database query, not the UI; limits at the server; TLS verification in the client; secrets in the secret manager.
- **Defence in depth** is added after the root fix, not instead of it.
- **Do not widen scope:** noteworthy non-security bugs go in a separate "observations" list.
- **If a fix is risky or large**, split it: (1) add the test and a feature flag or log-only mode, (2) enable, (3) remove the old path.
- **Document operational steps** (rotate X, set Y in the console, run migration Z) in the report under "Owner actions", in the order they must happen.

## Re-audit pass (after all fixes)

Fixes change the attack surface. Review them as new code:

1. List what changed since the baseline commit (`git diff --stat <baseline>`): files, routes, dependencies, config.
2. For those areas walk the domain checklists and playbook entries again. Look especially for new endpoints and inputs,
   loosened checks, changed error handling and new dependencies.
3. Run every reproduction test, the full suite, `scripts/scan.py all`, the other tools, and a secret scan over the diff.
   Compare with the baseline and open findings for anything new.
4. Re-walk every chain and update the coverage table.
5. Have a second agent or person review the Critical and High fixes when possible.

## Closing

- Update the report: fixed / open / accepted-risk / needs owner action, with dates and the tests that guard each fix.
- Update the project's own documentation (AGENTS.md/README/runbooks) for lasting changes (new env vars, new limits, new
  tests).
- Tell the owner plainly: what is fixed in code, what is tested, what is deployed (probably nothing yet), what is
  verified live (probably nothing), and what still needs them.

## Accepting risk

A finding can be closed as **accepted risk** only by the owner, with a written reason, an owner name/date, a review
date and any compensating control. The auditor records it; the auditor does not decide it.
