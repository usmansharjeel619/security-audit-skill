# Security audit: <project / area>

**Date:** YYYY-MM-DD · **Audited by:** <agent/person, model> · **Scope:** <repos, folders, environments> · **Commit audited:** `<short sha>`
**Project type(s):** <web app / API / mobile / desktop / CLI / IaC / CI> · **Stack:** <…> · **Mode:** read-only static review (no live testing) | with staging tests (authorised by <owner>, date)

## Summary for the owner (5 lines max)

- Overall: <one sentence: how safe is it to ship / keep running?>
- Worst problems in plain words: <1–3 items, with IDs>.
- Do today: <rotate X / restrict Y / switch Z off>.
- Decisions needed from you: <list>.
- Not checked: <the biggest gaps>.

## Scope and method

- In scope / out of scope:
- Rules of engagement followed (no production access, no destructive tests, no secrets printed):
- Tools used (name, version, command) and tools not available:
- Domains checked: <list of reference areas>

## System overview

Short description, trust boundaries and data flows (see `threat-model.md`). Data classes handled.

## Findings

| ID | Severity | Confidence | Title | Location | Status |
|---|---|---|---|---|---|
| X-1 | High | Confirmed | | `path:line` | Open |

Counts: Critical 0 · High 0 · Medium 0 · Low 0 · Info 0

## Findings in detail

<!-- one block per finding, copy templates/finding.md, ordered by severity -->

## Checked and found clean

| Area | What was examined (files, commands) | Result |
|---|---|---|
| | | clean |

## Not verified

| Item | Why not | What would verify it |
|---|---|---|
| | no server access / no phone / tool missing / needs owner console | |

## Owner actions (in order)

1. <rotate / change setting / approve …> (blocks: <IDs>)

## Recommended order of work

1. Critical and High (IDs), 2. quick wins, 3. Medium, 4. Low/Info, 5. regression tests and CI gates.

## Appendix

- Attack-surface table (`attack-surface.md`), threat model (`threat-model.md`)
- Tool output summaries (redacted: no secret values; fingerprints only)
- Fix log (`fix-log.md`) once fixes start
