---
name: security-audit
description: Run a complete security audit of any software project (website, web app, API/backend, mobile app for Android/iOS/React Native/Flutter, desktop app for Electron/Tauri/native, CLI, library, infrastructure-as-code, CI/CD) and then fix the findings one at a time with regression tests. Detects the project type and trust boundaries, builds a threat model and attack-surface inventory, checks secrets and git history, dependencies and supply chain, authentication, authorization/IDOR, injection, crypto, data protection and privacy, APIs, web, mobile, desktop, LLM/AI features, file uploads, rate limiting, infrastructure, CI/CD and business logic, and writes a severity-ranked report. Use when the user asks for a security audit, security review, penetration-test style code review, vulnerability assessment, hardening, "is this safe to ship", OWASP / MASVS / API Top 10 checks, secret or dependency scanning, or to fix security findings.
---

# Security audit: find everything, report honestly, fix safely

One method for any project type. Read the code and configuration, build a threat model, check only the domains that
apply, prove each finding with evidence, rank it, fix it with a regression test, and say exactly what was not checked.

## Ground rules (read first, follow always)

Full text: `references/00-ground-rules.md`.

1. **Authorised, non-destructive, local first.** Read code and config. Run tests and scanners locally. Never attack
   production or third-party systems, never run denial-of-service, brute force or destructive tests, never exfiltrate
   data. Dynamic tests against a live system need the owner's written go-ahead for that exact target.
2. **Never print a secret.** Report `file:line`, the rule, the length and a short fingerprint. Not the value. Not in the
   report, chat, commit messages or logs. Treat any secret found in history as leaked: the fix is rotation.
3. **Evidence or it did not happen.** Every finding has `file:line` (or a command and its output) and a way to
   reproduce or reason about it. Mark confidence honestly. No scanner output pasted in as a finding without a check.
4. **Read-only until the fix phase,** and in the fix phase change only what a finding needs. Other people or agents may
   be editing the same repository: run `git status` first and respect their uncommitted work.
5. **Report what was not verified** (no phone, no live server, no credentials, a tool not installed). A clean result
   with an empty "not verified" list is a red flag.
6. **The owner decides** on risk acceptance, downtime, key rotation, user-visible behaviour changes and anything
   outward-facing (deploy, push, billing, deleting data).

## Workflow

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

Use the tools you have (`references/02-tooling.md`: gitleaks, trufflehog, semgrep, `npm audit`, osv-scanner, trivy,
MobSF and more) and fall back to the manual method and `scripts/scan.py` when they are missing. **A scanner is a
lead, not a finding:** read the code, confirm reachability, then write it up.

Work path-first, not checklist-first: follow each high-value flow (sign-up, login, payment, upload, admin action,
data export, AI call) end to end through every layer, and ask at each step "what if the caller is hostile?".

### Phase 3: rate, de-duplicate, report

Rules: `references/03-severity-evidence-report.md`. Template: `templates/audit-report.md` (one block per finding:
`templates/finding.md`).

- Severity: **Critical / High / Medium / Low / Info**, aligned to CVSS v3.1/v4.0 bands, adjusted for real
  exploitability and impact in this project. Confidence: **Confirmed / Likely / Possible**.
- IDs are stable and prefixed by the audit area (for example `X-1`, `API-3`, `MOB-2`).
- Each finding: title, severity, confidence, location (`file:line`), what is wrong, exploit scenario, impact,
  evidence, fix, and a regression-test idea. No secret values.
- End with **what was checked and found clean** and **what was not verified**.
- Give the owner a 5-line summary first: the worst problems in plain words, what to do today, what needs a decision.

### Phase 4: fix

Details: `references/30-fix-phase.md`.

1. Order: Critical and High first, quick wins next, then the rest. Anything that rotates a secret, changes data,
   alters user-visible behaviour, or touches production needs the owner's approval first.
2. **One finding at a time:** smallest correct change, then a regression test that fails before and passes after, then
   the project's own tests and linters, then record it in the report (status, commit, test name).
3. Re-verify with the original reproduction, then re-run the relevant scanner.
4. Never commit secrets. Never "fix" a leak by deleting the file: rotate the credential, then clean history only if the
   owner agrees (history rewriting is outward-facing and needs approval).
5. Update the report with fixed / open / accepted-risk and what remains.

### Optional: several agents

`references/31-multi-agent.md`: how to split the audit by domain across agents or models, what each gets, and how a
lead reviewer merges, de-duplicates and independently verifies the findings before they are reported.

## Before you finish

- Every finding has evidence and no secret value; every Critical/High was verified by a second look.
- The "not verified" list is honest and specific.
- `references/99-common-mistakes.md` was read (false positives, over-claiming, missed classes).

## Files

- `scripts/scan.py`: read-only helper: `detect`, `secrets`, `history`, `hygiene`, `workflows`, `all` (`--help`).
- `references/`: one file per concern (loaded on demand).
- `templates/`: audit report, finding block, threat model, attack-surface table, fix log, regression-test patterns.
