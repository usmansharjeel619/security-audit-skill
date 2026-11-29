---
name: security-audit
description: Security audit of any software project (web, API, mobile, desktop, CLI, library, infrastructure-as-code, CI/CD, LLM features) by checklist and from the attacker's side, then fix what is found. Builds a threat model and attack-surface inventory, checks secrets, dependencies, auth, IDOR, injection, crypto, privacy, platform and pipeline risks, runs an attacker playbook with attack chains and safe local verification, reports by severity, and fixes with failing-then-passing tests and a re-audit. Use for a security audit or review, penetration test or pentest, hacking or "can this be hacked" questions about the user's own project, attack surface analysis, red team review, exploitability assessment, vulnerability assessment, hardening, "is this safe to ship", OWASP / MASVS / API Top 10 checks, secret or dependency scanning, or fixing security findings.
---

# Security audit: find, think like an attacker, report honestly, fix safely

One method for any project type. Read the code and configuration, build a threat model, check the domains that apply,
then look at the project as an attacker would. Prove each finding safely, rank it and the chains it forms, fix it with a
test that failed first, re-audit what changed, and say exactly what was not checked.

## Ground rules (read first, follow always)

Full text: `references/00-ground-rules.md`.

1. **Authorised, non-destructive, local first.** Read code and config. Run tests and scanners locally. Never attack
   production or third-party systems, never run denial-of-service, brute force or destructive tests, never exfiltrate
   data. Any check against the owner's live system needs their written go-ahead for that exact target and check, within
   the limits of `references/42-safe-verification.md`. Third-party systems: never.
2. **Never print a secret.** Report `file:line`, the rule, the length and a short fingerprint. Not the value. Not in the
   report, chat, commit messages or logs. Treat any secret found in history as leaked: the fix is rotation.
3. **Evidence or it did not happen.** Every finding has `file:line` (or a command and its output) and a way to
   reproduce or reason about it. Mark confidence honestly. No scanner output pasted in as a finding without a check.
4. **The project stays read-only until the fix phase** (audit-time tests live in a scratch copy), and in the fix
   phase change only what a finding needs. Other people or agents may
   be editing the same repository: run `git status` first and respect their uncommitted work.
5. **Report what was not verified** (no phone, no live server, no credentials, a tool not installed). A clean result
   with an empty "not verified" list is a red flag.
6. **The owner decides** on risk acceptance, downtime, key rotation, user-visible behaviour changes and anything
   outward-facing (deploy, push, billing, deleting data).

## Workflow

| Phase | Do | Load | Output |
|---|---|---|---|
| 0 Scope | agree scope and rules of engagement | `00` | scope written in the report |
| 1 Recon | map the project, trust boundaries, entry points, assets | `01` | threat model, attack surface |
| 2 Audit | domain checklists and tools | `02`, `10`–`27` (table below) | checked leads |
| 3 Attacker pass | techniques, safe proof, chains | `40`–`42` | proofs, chains, coverage |
| 4 Report | rate, de-duplicate, write up | `03` | audit report |
| 5 Fix | failing test, smallest fix, re-check | `30` | fixes, tests, fix log |
| 6 Re-audit | changed areas, chains, scanners | `30` | updated report |

Check `99` before finishing.

### Phase 0: scope and rules of engagement

Ask once, then proceed with defaults: what is in scope (repos, folders, environments), what is off limits, whether
a live target may be probed (default: no), the data classes handled (personal, payment, health, children, credentials),
who the attackers are (anonymous internet, authenticated user, malicious tenant, insider, compromised dependency), and
the compliance context if any (GDPR, PCI-DSS, HIPAA, app-store rules). Write the answers into the report.

### Phase 1: reconnaissance, threat model, attack surface

Detail: `references/01-recon-threat-model.md`. Output: `templates/threat-model.md` and `templates/attack-surface.md`.

1. Run the helper (read-only, Python 3.9+, standard library only):
   ```bash
   python3 <skill-dir>/scripts/scan.py detect <project>
   ```
   It lists project types, manifests, frameworks and entry points. Confirm by reading the manifests and the README.
2. Identify **project type(s)** and therefore which domain checklists apply (table below). Many projects are several
   types at once (for example React Native app + Node API + GitHub Actions + a server).
3. Draw the **trust boundaries** and data flows: who sends what to whom, where authentication happens, where data is
   stored, which third parties receive data (analytics, AI providers, payment, push, ads).
4. Build the **attack-surface inventory**: every route, socket, deep link, IPC channel, CLI argument, file parser,
   webhook, scheduled job, admin interface, environment variable and external call. Each row names its auth, its input
   and its owner file.
5. List the **assets** (credentials, personal data, money, availability, reputation) and the **top threats** (STRIDE),
   so you check the high-impact paths first.

### Phase 2: audit (load only the references that apply)

| Project has… | Load |
|---|---|
| any repository | `10-secrets-and-git-history.md`, `11-dependencies-and-supply-chain.md` |
| users, logins, sessions, tokens | `12-authentication-and-sessions.md`, `13-authorization-and-idor.md` |
| any input from outside (HTTP, files, messages, CLI, IPC, deep links) | `14-injection-and-input-validation.md` |
| any cryptography, hashing, tokens, TLS, encryption at rest | `15-cryptography.md` |
| personal data, chats, logs, analytics, backups | `16-data-protection-and-privacy.md` |
| an HTTP/GraphQL/gRPC/WebSocket API | `17-api-security.md` |
| a website or web UI, or an API consumed by browsers | `18-web-security.md` |
| a mobile app | `19-mobile-security.md` |
| a desktop app (Electron, Tauri, native) | `20-desktop-security.md` |
| LLM / AI features, prompts, agents, AI provider calls | `21-llm-and-ai-security.md` |
| uploads, downloads, document or media processing | `22-file-uploads-and-parsing.md` |
| public endpoints, costs, queues, sockets | `23-rate-limiting-and-dos.md` |
| servers, Docker, Kubernetes, Terraform, cloud accounts, reverse proxies, backups | `24-infrastructure-and-cloud.md` |
| CI/CD, release pipelines, build scripts, deploy scripts | `25-cicd-and-release.md` |
| money, quotas, roles, workflows, referrals, state machines | `26-business-logic.md` |
| a CLI, SDK, library or plugin | `27-cli-libraries-and-packages.md` |
| anything, for the attacker pass (Phase 3) | `40-attacker-playbook.md`, `41-attack-chains.md`, `42-safe-verification.md` |

Use the tools you have (`references/02-tooling.md`: gitleaks, trufflehog, semgrep, `npm audit`, osv-scanner, trivy,
MobSF and more) and fall back to the manual method and `scripts/scan.py` when they are missing. **A scanner is a
lead, not a finding:** read the code, confirm reachability, then write it up.

Work path-first, not checklist-first: follow each high-value flow (sign-up, login, payment, upload, admin action,
data export, AI call) end to end through every layer, and ask at each step "what if the caller is hostile?".

### Phase 3: attacker pass

Checklists find missing controls; this pass finds ways in. Do it in every audit unless the owner narrows the scope.

1. **Techniques:** from each attacker position (anonymous, user, other tenant, malicious app or pull request,
   compromised dependency, low-privilege shell), walk `references/40-attacker-playbook.md` for the surfaces present.
   Each entry says what the attacker does, how to find and confirm it, which variants to check, and its CWE, CAPEC and
   ATT&CK IDs.
2. **Proof:** confirm only as in `references/42-safe-verification.md`: isolated copy, fake data and providers, a minimal
   reproduction as an automated test (`templates/verification-test.md`), harmless markers, then stop.
3. **Chains:** match what each finding gives to what another needs and score the end-to-end path
   (`references/41-attack-chains.md`).
4. **Coverage:** record each technique as found, not found (what was examined), not applicable or not verified.

### Phase 4: rate, de-duplicate, report

Rules: `references/03-severity-evidence-report.md`. Template: `templates/audit-report.md` (one block per finding:
`templates/finding.md`).

- Severity: **Critical / High / Medium / Low / Info**, aligned to CVSS v3.1/v4.0 bands, adjusted for real
  exploitability and impact in this project. Confidence: **Confirmed / Likely / Possible**.
- IDs are stable and prefixed by the audit area (for example `X-1`, `API-3`, `MOB-2`); chains are `CH-n`.
- Each finding: title, severity, confidence, location (`file:line`), technique IDs, what is wrong, exploit scenario,
  impact, evidence, fix, and a reproduction or regression test. No secret values.
- Report the attack paths and the attacker-pass coverage with the findings.
- End with **what was checked and found clean** and **what was not verified**.
- Give the owner a 5-line summary first: the worst problems in plain words, what to do today, what needs a decision.

### Phase 5: fix

Details: `references/30-fix-phase.md`. Start after the owner has seen the report summary.

1. Order: Critical and High first (break chains at their cheapest strong link), then quick wins, then the rest.
2. For each confirmed finding: **write the failing reproduction test** and watch it fail for the right reason; apply
   the **smallest fix**; run the test, **then the full suite**, type-check and lint; **re-run the playbook check** for
   that technique and its variants; update the report and the fix log.
3. One finding at a time. Only low-risk fixes may be batched (rules in `30`), each with its own check and log row.
4. **Ask the owner first** for risky changes, user-visible behaviour, data migrations or deletion, key rotation, server,
   cloud or CI settings, and anything outward-facing (push, deploy, publish, history rewrite, spending).
5. Never commit secrets. Never "fix" a leak by deleting the file: rotate the credential, then clean history only if the
   owner agrees.

### Phase 6: re-audit

After the last fix, audit the **changed areas again** against the baseline commit: their checklists and playbook
entries, every reproduction test, affected chains, the scanners and a secret scan of the diff. Update the report:
fixed / open / accepted-risk / needs owner action, and what is tested, deployed and verified live.

### Optional: several agents

`references/31-multi-agent.md`: how to split the audit by domain across agents or models, what each gets, and how a
lead reviewer merges, de-duplicates and independently verifies the findings before they are reported.

## Before you finish

- Every finding has evidence and no secret value; every Critical/High and every chain was verified by a second look.
- The coverage table shows which attacker techniques were checked; unchecked ones are in "not verified".
- The "not verified" list is honest and specific.
- Shipped packages were checked against the source (`25`); every finding ID has an owner or a recorded decision (`30`).
- `references/99-common-mistakes.md` was read (false positives, over-claiming, missed classes).

## Files

- `scripts/scan.py`: read-only helper: `detect`, `secrets`, `history`, `hygiene`, `workflows`, `all` (`--help`).
- `references/`: one file per concern (loaded on demand).
- `templates/`: audit report, finding block, threat model, attack-surface table, verification test, fix log,
  regression-test patterns.
