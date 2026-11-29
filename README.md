# Security audit agent skill

An agent skill for Claude Code, OpenAI Codex or any agent that reads `SKILL.md`. Point it at a project you own and it:

1. **Maps** the project: detects the type(s) and stack, draws the trust boundaries, builds a threat model and an
   attack-surface inventory (every route, socket, deep link, IPC channel, CLI argument, job and webhook).
2. **Audits** it, loading only the checklists that apply: secrets and git history, dependencies and supply chain,
   authentication, authorization and IDOR, injection and input validation, cryptography, data protection and privacy,
   APIs (OWASP API Top 10), web (OWASP Top 10, headers, CORS, CSRF, cookies, CSP), mobile (OWASP MASVS), desktop
   (Electron, Tauri, native), LLM and AI features (OWASP LLM Top 10), file uploads, rate limiting and DoS,
   infrastructure and cloud, CI/CD and business logic.
3. **Looks at it the way an attacker would**, with a playbook for web, API, mobile, desktop, LLM, cloud and servers,
   CI/CD and supply chain: how each technique works, how to find it in code and configuration, how to confirm it
   safely and which variants to check. Entries map to CWE, CAPEC and MITRE ATT&CK (Enterprise and Mobile), plus ATLAS
   for AI. It then combines findings into **attack chains** and scores the end-to-end path.
4. **Proves findings without causing harm**: an isolated local copy with fake data and providers, a minimal
   reproduction written as an automated test, harmless markers, and strict limits on anything live.
5. **Uses the tools you have** (gitleaks, trufflehog, semgrep, `npm audit`, osv-scanner, trivy, ZAP, nuclei, MobSF,
   actionlint…) and falls back to a manual method plus a bundled, dependency-free Python helper when they are missing.
6. **Reports** with a CVSS-aligned severity rubric (Critical / High / Medium / Low / Info), confidence levels, strict
   evidence rules (`file:line`, never a secret value) and a standard template: findings, attack paths, technique
   coverage, what was checked and found clean, and what was **not** verified.
7. **Resolves** the findings: every finding assigned (fix, accepted risk or deferred) and reconciled at the end;
   failing test first, smallest fix, full test suite, existing clients checked, then the attacker check again for the
   technique and its variants, with the report and fix log updated. Only low-risk fixes are batched; risky changes wait
   for the owner. A **re-audit** of the changed areas closes the work, and approved deployments follow a checklist with
   backup, rollback and a user-flow test.
8. **Optionally splits the audit across several agents or models** by domain, with a lead reviewer who merges,
   de-duplicates and independently verifies the findings.

Works on websites and web apps, APIs and backends, mobile apps (Android, iOS, React Native, Flutter, native), desktop
apps (Electron, Tauri, native), CLIs and libraries, infrastructure-as-code and CI/CD pipelines, or any mix of these.

## Rules of engagement (built in)

- For your own projects, or ones you are authorised in writing to test. The goal is to find and fix weaknesses.
- Static review and local tests first. **No attacks on production or third-party systems.** The only live check allowed
  is a read-only, rate-limited one against your own system that you name in writing, using your own test accounts. No
  denial of service, brute force, destructive tests or data exfiltration.
- **Secrets are never printed.** Evidence is `file:line`, the rule, the length and a short fingerprint.
- The project is read-only until the fix phase; nothing outward-facing (push, deploy, key rotation, history rewrite)
  without approval.
- The playbook describes techniques and how to check for them; it ships no exploit kits or payloads aimed at others.
- Honest reporting: written · tested · deployed · verified live are kept apart, and "not verified" is never empty.

This skill is a method and checklists, not a certification. It does not replace a professional penetration test, and a
code review cannot prove compliance with GDPR, PCI-DSS or similar standards.

## Install

The skill is the `security-audit/` folder.

**Claude Code**

```bash
# personal (all projects)
git clone https://github.com/usmansharjeel619/security-audit-skill.git
mkdir -p ~/.claude/skills && cp -r security-audit-skill/security-audit ~/.claude/skills/
# or per project: copy it to <project>/.claude/skills/security-audit
```

**OpenAI Codex**

```bash
mkdir -p ~/.codex/skills && cp -r security-audit-skill/security-audit ~/.codex/skills/
```

**Any other agent:** tell it to read `security-audit/SKILL.md` and follow it.

On Windows (PowerShell): `Copy-Item -Recurse security-audit-skill\security-audit $HOME\.claude\skills\`.

## Use

Ask your agent, for example:

- "Run a full security audit of this project and give me the report."
- "Security-review the mobile app and the API behind it. Read-only; don't contact production."
- "Check this repository for leaked secrets, including git history, and tell me what to rotate."
- "Audit our GitHub Actions workflows and deploy scripts."
- "Look at this like an attacker: what could someone with a free account do? Verify on a local copy only."
- "Do a penetration test of my own API on a local copy and show me the attack chains."
- "Is this safe to ship? Then fix the High findings, each with a failing test first, and re-audit."
- "Split the audit across three agents (backend, app, infrastructure) and merge the results."

Or run the helper yourself (Python 3.9+, standard library only, read-only, no network):

```bash
python3 security-audit/scripts/scan.py detect  ./my-project          # project types, stacks, entry points
python3 security-audit/scripts/scan.py secrets ./my-project          # working-tree secrets (values never printed)
python3 security-audit/scripts/scan.py history ./my-project          # whole git history, all branches
python3 security-audit/scripts/scan.py hygiene ./my-project          # .gitignore coverage, tracked sensitive files
python3 security-audit/scripts/scan.py workflows ./my-project        # GitHub Actions checks
python3 security-audit/scripts/scan.py all ./my-project --out ../audit-out   # everything, to scan.md + scan.json
```

The `workflows` check flags unpinned actions, broad permissions, privileged triggers that fetch pull-request code and
`${{ github.event.* }}` expressions inside `run:` / `script:` blocks. The `hygiene` check also reports unanchored
`android/`, `ios/`, `build/` and `dist/` rules in `.gitignore` files that match source files, a way code goes missing
from released packages.

Write the output **outside** the project, so nothing sensitive lands in the repository. The script is a starting
point and a cross-check, not a replacement for gitleaks, trufflehog or semgrep.

## What is inside

```
security-audit/
├── SKILL.md                              workflow the agent follows
├── scripts/scan.py                       read-only helper (detect, secrets, history, hygiene, workflows)
├── references/
│   ├── 00-ground-rules.md                authorisation, forbidden actions, secrets handling, honest reporting
│   ├── 01-recon-threat-model.md          detect type, trust boundaries, assets, STRIDE, attack surface
│   ├── 02-tooling.md                     tools per task, how to run them safely, manual fallbacks, triage
│   ├── 03-severity-evidence-report.md    severity rubric, confidence, evidence rules, IDs, report layout
│   ├── 10-secrets-and-git-history.md
│   ├── 11-dependencies-and-supply-chain.md
│   ├── 12-authentication-and-sessions.md
│   ├── 13-authorization-and-idor.md
│   ├── 14-injection-and-input-validation.md   SQL/NoSQL/command/template/XSS/SSRF/traversal/deserialization
│   ├── 15-cryptography.md
│   ├── 16-data-protection-and-privacy.md
│   ├── 17-api-security.md                OWASP API Top 10 (REST, GraphQL, gRPC, WebSocket)
│   ├── 18-web-security.md                OWASP Top 10, headers, CORS, CSRF, cookies, CSP
│   ├── 19-mobile-security.md             OWASP MASVS, Android, iOS, React Native, Expo, Flutter
│   ├── 20-desktop-security.md            Electron, Tauri, native, updater signing, IPC
│   ├── 21-llm-and-ai-security.md         OWASP LLM Top 10, prompt injection, cost abuse, data leakage
│   ├── 22-file-uploads-and-parsing.md
│   ├── 23-rate-limiting-and-dos.md
│   ├── 24-infrastructure-and-cloud.md    servers, proxies, CDN, Docker, Kubernetes, IaC, cloud IAM, backups
│   ├── 25-cicd-and-release.md            action pinning, secrets, pull_request_target, signing, publishing
│   ├── 26-business-logic.md
│   ├── 27-cli-libraries-and-packages.md
│   ├── 30-fix-phase.md                   approval matrix, test-first fix loop, batching, re-audit
│   ├── 31-multi-agent.md                 splitting the audit, merging, de-duplicating, verifying
│   ├── 40-attacker-playbook.md           attacker's view per surface, mapped to CWE / CAPEC / ATT&CK / ATLAS
│   ├── 41-attack-chains.md               combining findings, scoring the path, worked examples
│   ├── 42-safe-verification.md           prove it on a local copy; live limits; ZAP, nuclei, semgrep, adb…
│   └── 99-common-mistakes.md             false positives, missed classes, process mistakes
└── templates/                            audit report, finding, threat model, attack surface, verification
                                          test (TS/JS, Python, Kotlin), fix log, regression-test patterns
```

## License

MIT. See [LICENSE](LICENSE).
