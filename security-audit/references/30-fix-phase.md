# Fix phase

Start only after the report exists and the owner has seen the summary. Fixing is changing someone's project: be
careful, small and reversible.

## Preconditions

- `git status` clean or the dirty files are yours; no other agent has claimed the files (check the project's task
  tracker/AGENTS.md if there is one). Work on a branch or a separate worktree when possible.
- Tests run and pass **before** you start (record the baseline; note pre-existing failures).
- Approval matrix:

| Change | Approval |
|---|---|
| Pure code fix with a test, no behaviour change for legitimate users | go ahead, report after |
| Behaviour change visible to users (new limits, stricter validation, removed endpoint, forced re-login) | ask the owner first |
| Database migration, data deletion or rewrite, key rotation, secret change, dependency major upgrade | ask first; back up first |
| Server/infrastructure change, firewall, DNS, cloud IAM, CI secrets, branch protection | **owner action** or explicit approval; provide exact steps |
| Git history rewrite, force push, deploy, publish, release, spending money | explicit approval each time |
| Rotating a leaked credential | owner/operator action: give the steps; verify the old one is dead afterwards |

## Loop (one finding at a time)

1. **Pick** the next finding (Critical/High first; cheap wins early; group findings sharing a root cause).
2. **Reproduce** it locally (or write a failing test that demonstrates it). If you cannot, lower the confidence and say so.
3. **Design the smallest correct fix.** Fix the cause, not the symptom (parameterise, do not blocklist). Prefer a shared helper/middleware over per-site patches. Keep the public behaviour the same unless the approval matrix says otherwise.
4. **Write the regression test first** (it must fail without the fix and pass with it): see `templates/regression-test-patterns.md`.
5. **Apply the fix.** Do not reformat unrelated code, upgrade unrelated packages or refactor beyond need.
6. **Run** the new test, the project's full test suite, type-check and lint. Fix what you broke.
7. **Re-verify** the original reproduction and, where relevant, re-run the scanner that found it.
8. **Record** it: update the finding's status (`Fixed (unverified)` until verified on the real environment, then `Fixed and verified`), the files changed, the test name, and (if committed) the commit id. Use `templates/fix-log.md`.
9. **Commit** per finding (message: `security: <ID> <short description>`; body: what and why, no exploit details beyond need, no secrets) only when the owner has asked for commits; never push without approval.

## Rules

- **No secrets in commits, tests or fixtures.** Use obviously fake values.
- **Never delete the evidence:** do not fix a leaked secret by deleting the file and calling it done: rotate, then clean; keep the report entry.
- **Keep fixes backward compatible** where clients you do not control exist (published mobile apps): old app versions will keep calling old endpoints; plan deprecation, minimum-version checks, and server-side enforcement before client changes.
- **Fix at the right layer:** authorisation in the server and database query, not the UI; limits at the server; TLS verification in the client; secrets in the secret manager.
- **Defence in depth** is added after the root fix, not instead of it.
- **Do not widen scope:** noteworthy non-security bugs go in a separate "observations" list.
- **If a fix is risky or large**, split it: (1) add the test and a feature flag or log-only mode, (2) enable, (3) remove the old path.
- **Document operational steps** (rotate X, set Y in the console, run migration Z) in the report under "Owner actions", in the order they must happen.

## After the loop

- Re-run the complete audit scripts and tools; compare with the baseline; list new findings introduced.
- Run the full test suite one more time; run a secret scan over the diff.
- Update the report: fixed / open / accepted-risk / needs owner action, with dates and the tests that guard each fix.
- Update the project's own documentation (AGENTS.md/README/runbooks) for lasting changes (new env vars, new limits, new tests).
- Tell the owner plainly: what is fixed in code, what is tested, what is deployed (probably nothing yet), what is verified live (probably nothing), and what still needs them.

## Accepting risk

A finding can be closed as **accepted risk** only by the owner, with a written reason, an owner name/date, a review
date and any compensating control. The auditor records it; the auditor does not decide it.
