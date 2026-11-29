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
- Attacker pass: <positions assumed, surfaces covered, where verification ran (local copy / emulator / authorised
  target, with its authorisation record)>

## System overview

Short description, trust boundaries and data flows (see `threat-model.md`). Data classes handled.

## Findings

| ID | Severity | Confidence | Title | Location | Status |
|---|---|---|---|---|---|
| X-1 | High | Confirmed | | `path:line` | Open |

Counts: Critical 0 · High 0 · Medium 0 · Low 0 · Info 0

## Attack paths

| Chain | Severity | Confidence | Start → end | Links | Cheapest break | Status |
|---|---|---|---|---|---|---|
| CH-1 | | | anonymous → … | X-2 → X-5 | | Open |

<!-- one record per chain (references/41-attack-chains.md), or "no realistic chain found" and what was tried -->

## Findings in detail

<!-- one block per finding, copy templates/finding.md, ordered by severity -->

## Attacker-pass coverage

| Technique | Result: found (ID) / not found / not applicable / not verified | What was examined, or why not |
|---|---|---|
| PB-ID-1 | | |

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
