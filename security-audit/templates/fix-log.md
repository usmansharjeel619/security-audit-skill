# Fix log

Baseline before fixes: tests `<pass/fail counts>`, typecheck `<ok>`, scanner results `<summary>`, commit `<sha>`.

## Assignment (fill before the first fix; reconcile before reporting done)

One row for every finding and chain ID in the report.

| ID | Decision: fix / accepted risk / deferred | Owner (agent or person) | Reason: accepted = the owner's words; deferred = why and until when | Final status |
|---|---|---|---|---|
| X-1 | fix | `<agent>` | | |
| X-2 | accepted risk | `<owner>` | "`<reason>`" (`<date>`, review `<date>`) | |
| X-3 | deferred | `<name>` | waits for `<what>`; revisit `<date>`; owner told `<date>` | |

Reconciled against the report on `<date>`: `<n>` IDs in the report, `<n>` rows · fixed `<n>` · accepted `<n>` ·
deferred `<n>` · open `<n>` · false positive `<n>`.

## Fixes

| ID (batch) | Approval needed? (who/when) | Change summary | Files | Failing test first | Test, full suite and lint after | Technique and variants re-checked | Commit | Status | Owner action left |
|---|---|---|---|---|---|---|---|---|---|
| X-1 | none / owner OK 2026-… | | | `tests/…::name` failed: `<assertion>` | pass · suite pass · lint ok | PB-AZ-1: read, export and socket refused; sibling opened as X-9 | `abc1234` | Fixed (unverified: not deployed) | rotate key in console |

Keep these four apart in every row or note: **code written · tests passed · deployed · verified live**.

Changed error codes, response shapes, auth or limits: `<which, or none>` · clients and released versions checked
`<list>` · each new error shows a readable, translated message `<test or evidence>`.

## Deployment (only if approved)

Approved by `<who, when, target>` · previous version `<…>` · fresh backup `<location, read check>` · rollback copy
`<location>` · dependencies installed `<command, or unchanged>` · health and running version `<result>` · migrations
`<result>` · logs `<result>` · user-flow smoke test `<result>` · test data removed `<yes / what remains>` · permissions
on database and backups `<modes read back>` · rolled back `<no / why>`.

## Re-audit of changed areas (after the last fix)

Diff reviewed `<baseline>..<head>` · areas and playbook entries re-checked `<list>` · all reproduction tests `<result>` ·
full test suite `<result>` · chains re-walked `<result>` · secret scan on the diff `<result>` · tools re-run `<result>` ·
new findings introduced `<none/IDs>`.
