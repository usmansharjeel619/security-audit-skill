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

## Assign every finding (before the first fix)

Findings get lost between report and fix: Low ones, merged duplicates, "later" items. Before changing code, list
**every** finding and chain ID from the report in the assignment table (`templates/fix-log.md`), each with one decision:

| Decision | The row needs |
|---|---|
| **Fix** | one named owner (agent or person) |
| **Accepted risk** | the owner's reason, in their words (see *Accepting risk*) |
| **Deferred** | why, what it waits for, when it is looked at again, and that the owner has been told |

No blank rows and no ranges ("all the Lows"). **Before reporting done, reconcile:** take the ID list from the report
itself (not from the table or memory), compare both ways and give every ID a final status. Merged duplicates list both
IDs; findings opened while fixing are added to both documents. State the counts (fixed, accepted, deferred, open, false
positive); they must add up to the number of IDs.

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
   existing test to get a pass without telling the owner why. If errors, response shapes, authentication or limits
   changed, check the clients too (*Existing clients and user messages*, below).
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

## Existing clients and user messages

A server-side fix can be correct and still lock users out or show them a raw error. Whenever a fix changes an **error
code or status, a request or response shape, authentication or session behaviour, or a limit**:

1. **Read the code that consumes it:** search every client (web, mobile, desktop, CLI, scripts, integrations) for the
   codes, status checks and field names, including how shared request helpers handle errors (a new `401` may sign the
   user out; a `429` may be retried in a loop).
2. **Check versions already installed** (read the client at its released tags): what do they do with the new answer?
3. **Every new error reaches the user as a readable message, translated** into each language the product ships, saying
   what to do next (wait, sign in again, send less). Never a raw code, a crash or silence.
4. **Test it from the client side** (the error maps to its message; the session survives when it should) and run the
   client's own tests, type-check and translation check.
5. A change that users will notice needs the owner's approval (matrix above).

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

## Deploying approved fixes

Only with explicit approval for this deployment (matrix above), naming the target and the checks to run on it. Follow
the project's runbook; make sure these happen:

1. **Before:** record the running version. Take a **fresh backup** of data and configuration (not last night's) and
   check it can be read. Keep a **rollback copy of the current code** (or the previous image or release) and know how to
   restore, including after a migration that cannot be reversed.
2. **Install exactly what the runtime needs,** from the lockfile, when dependencies changed. Read how the service starts
   first: do not drop development dependencies if it runs through one (a TypeScript runner, a loader, a process
   manager).
3. **Restart, then check:** health endpoint, the new version is the one running, migrations applied (read the migration
   record, not only the exit code), no new errors in the logs since the restart.
4. **Smoke-test a real user flow** end to end (sign in, the main action, one fixed path refusing the bad request) with a
   test account, within the live limits in `42`. A health check does not show that users can work.
5. **Clean up** test accounts and data; say what could not be removed.
6. **Restrict permissions** on the database (with its journal or WAL files), backups, rollback copies and secret files
   to the accounts that need them (`24`), and read the modes back.
7. **If a check fails,** roll back, confirm the old version works and report. Record versions, backup and rollback
   locations and every result. Only what was checked on the live system becomes `Fixed and verified`.

## Closing

- Reconcile the assignment table against the report: no ID without a final status.
- Update the report: fixed / open / accepted-risk / needs owner action, with dates and the tests that guard each fix.
- Update the project's own documentation (AGENTS.md/README/runbooks) for lasting changes (new env vars, new limits, new
  tests).
- Tell the owner plainly: what is fixed in code, what is tested, what is deployed (probably nothing yet), what is
  verified live (probably nothing), and what still needs them.

## Accepting risk

A finding can be closed as **accepted risk** only by the owner, with a written reason, an owner name/date, a review
date and any compensating control. The auditor records it; the auditor does not decide it.
