# Optional: multi-agent audit

Use when the project is large, has several distinct layers, or you want independent eyes on the same code. A single
agent following SKILL.md is enough for most projects.

## Roles

| Role | Does |
|---|---|
| **Lead** (one agent) | Runs Phase 0–1 (scope, detect, threat model, attack-surface table), splits the work, merges, de-duplicates, verifies Critical/High, writes the final report and the owner summary |
| **Domain auditors** (2–6 agents) | Each owns a slice, follows only its reference files, writes findings with its own ID prefix |
| **Attacker reviewer** (optional) | Runs the attacker pass (40–42) across slices, looks at the seams between them and builds chains (`CH-n`) from everyone's findings |
| **Verifier** (the lead, or a different model/agent) | Independently re-checks every Critical/High and a sample of the rest before they are reported |
| **Fixer(s)** (after the report) | Apply approved fixes one finding at a time (30-fix-phase.md); one fixer per file set, never two on the same files; merge as in *Parallel fixing and merging* |

## How to split

By **layer or surface**, with no overlapping file ownership:

| Slice | Typical references | Prefix |
|---|---|---|
| Backend code: routes, auth, authorisation, validation, crypto, WebSocket | 12 13 14 15 17 22 23 26 | `API-` |
| Client app (mobile/web/desktop) | 19 / 18 / 20, 12 (client side), 16 (client storage) | `MOB-` `WEB-` `DSK-` |
| AI/LLM features | 21 (+ 23, 26) | `LLM-` |
| Cross-cutting and infrastructure: secrets and history, dependencies, deploy, server docs, CI/CD, privacy and data flows, translation/build scripts | 10 11 16 24 25 | `X-` |
| Business logic and abuse | 26 | `BL-` |

Give the split by different **models or tools** when possible: independent reviewers miss different things (one
agent reads the code deeply; another runs scanners; another tries to refute findings).

## Brief for each auditor (copy and fill)

```
Project: <path or repo>. Read AGENTS.md/README first. READ-ONLY: do not edit, commit, push or contact production.
Your slice: <layers/folders/files>. Out of scope (another agent owns it): <list>.
Load these references from the security-audit skill: <numbers>. Use tools if installed, otherwise manual methods.
Output: <report path>, using templates/audit-report.md. ID prefix: <PREFIX>-n. One finding per root cause.
Rules: evidence file:line; never print secret values or personal data; mark confidence; list "checked clean" and
"not verified". Tell the lead about anything you find outside your slice instead of investigating it.
Return: a table of findings (ID, severity, confidence, title, location).
```

## Lead: merge and verify

1. **Collect** all reports. Normalise severities to the rubric (03). One agent's "High" may be another's "Medium" for the same class: re-rate with the same rules.
2. **De-duplicate** by root cause. If two agents report the same defect (for example a missing ownership check seen in both the client and server slices), keep one finding, list all locations, credit both IDs (`API-4 = MOB-7`).
3. **Link chains:** findings that combine (leaked key + no rate limit = abuse of billing) get a `CH-n` entry referencing
   each, scored as in `41-attack-chains.md`.
4. **Verify:** for each Critical/High, reproduce or re-read the path yourself. If a finding does not survive, mark `False positive (reason)`, or lower confidence. Verify a sample (about 20%) of Medium and Low for accuracy; if the sample shows a high error rate, send that auditor's report back.
5. **Resolve conflicts** ("agent A says protected, agent B says open"): trace the actual call path together; record the resolution.
6. **Gaps:** compare the attack-surface table with the findings and checked-clean lists; every row must be covered by someone, otherwise add it to "not verified" or assign it.
7. **Write the final report:** global ordering by severity, stable IDs from each agent's prefix, consolidated "checked clean" and "not verified", an "owner actions" list in dependency order (rotate keys → deploy fix → enable restriction), and the 5-line summary.

## Parallel fixing and merging

Before the fixers start, the lead sets up and records in the tracker:

- the assignment table (30): every finding ID has an owner or a recorded decision;
- an **own checkout** (worktree or clone) and branch for each agent, and an **own test port**, test database and
  temporary folder, so one run cannot hit another's server or data;
- **numbers reserved in advance** for anything two branches could both take: database migrations, version or build
  numbers;
- who owns each shared file; a change to a shared contract (helper signature, error shape, schema) is told to the others.

Merging:

1. Merge one branch at a time into an integration branch. Read both sides of every conflict and keep both sides' tests.
2. **Re-run every suite on the merged result** (tests, type-check, lint, build, from a clean install). Never assume two
   green branches make a green merge: a clean text merge can still duplicate or reorder migrations, call a changed
   helper the old way or leave a test double that no longer matches.
3. Run the migrations on an empty database and on a copy of the previous schema with sample data.
4. Where one branch's test expects behaviour another changed on purpose, update the expectation and say so; never delete
   it to get a pass.
5. The re-audit (30) runs on the merged commit, which is the one that ships.

## Rules for parallel work

- Auditors are read-only and write only to their own report file/folder (outside the audited repository).
- If any agent might also be fixing code, claim files in the project's tracker before editing (a task row with agent, files, expected result); never edit files another agent has claimed or changed.
- Secrets: nobody pastes a found value into a message to another agent; refer by `file:line` and fingerprint.
- Time-box each auditor (for example, one pass per domain); the lead decides when to stop.
- When the same project is audited again, keep the old IDs and mark each as `Fixed and verified` or still open.
