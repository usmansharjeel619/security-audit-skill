# Severity, confidence, evidence and the report

## Severity (CVSS-aligned, adjusted for reality)

Start from the CVSS v3.1 base score (or v4.0) of the issue as it exists in this project, then adjust for exposure,
reachability and the data involved. State the vector or the reasoning in one line.

| Severity | CVSS | Typical examples |
|---|---|---|
| **Critical** | 9.0–10.0 | Unauthenticated remote code execution; SQL injection exposing all data; live production secret or cloud key in a public place; auth bypass to admin; account takeover of any user with no interaction; payment tampering at scale |
| **High** | 7.0–8.9 | IDOR to other users' private data; stored XSS in an authenticated area; SSRF to cloud metadata; leaked secret in git history that is still valid; missing authorisation on a state-changing endpoint; unauthenticated costly AI/API calls; Electron renderer to RCE; unsigned auto-update |
| **Medium** | 4.0–6.9 | Missing rate limit on login/OTP; reflected XSS needing interaction; CSRF on a low-impact action; weak session handling; verbose errors with internals; sensitive data in logs; outdated dependency with a reachable moderate CVE; permissive CORS with credentials off |
| **Low** | 0.1–3.9 | Missing hardening headers; cookie flag gaps with other mitigations; information disclosure of versions; debug flag defaults off; minor privacy gaps |
| **Info** | none | Best-practice notes, observations, defence in depth, items to watch |

Adjustments that matter:

- **Raise** when: reachable without authentication, no user interaction, wide blast radius (all users), sensitive
  data (credentials, health, payment, minors, messages), easy to automate, existing public exploit.
- **Lower** when: needs an already-privileged attacker, a precondition that is unlikely, a compensating control
  exists (verified, not assumed), only affects the attacker's own data, dev/test-only code path.
- **Chains:** report each link, then add a `CH-n` entry when the links together are worse, scored as one end-to-end
  scenario (`41-attack-chains.md`).
- Do not inflate: a missing header is not High. Do not deflate: an exposed live key is not Low because "it is only a
  test project" unless you verified that.
- Public-by-design identifiers (Firebase web config, AdMob app IDs, Google Maps keys restricted by referrer/package,
  Stripe publishable keys, Sentry DSNs) are **Info** unless the key is unrestricted and billable.

## Confidence

| Level | Meaning |
|---|---|
| **Confirmed** | You reproduced it, or read the full path from entry point to sink with no mitigation and can state the exact input. |
| **Likely** | The path exists in code; one step (runtime config, a version, a deployed setting) could not be checked. |
| **Possible** | Plausible from a pattern or scanner hit; reachability or impact unproven. List under "needs follow-up", and do not rate it above Medium without more evidence. |

## Evidence rules

- Location: `path/to/file.ext:LINE` (and the commit id for history). One finding may list several locations.
- Quote at most 3 lines of code, and **never a secret or personal data** (replace with `<REDACTED len=40 fp=ab12cd34>`).
- For tool output, cite the tool, version and rule id; keep only the relevant lines.
- Reproduction: the exact request or steps against a local or authorised test instance, with test data. Say what you
  expected and what you got.
- If you could not confirm, say so and lower the confidence. Never write "might be vulnerable" as a finding without a
  stated reason.
- Evidence of absence: for "checked clean" items list what you looked at (files, commands), so the reader can trust
  it or repeat it.

## IDs

`<PREFIX>-<n>`, stable once assigned (never renumber after sharing). Suggested prefixes: `SEC` (secrets), `DEP`,
`AUTH`, `AZ` (authorisation), `INJ`, `CRY`, `DATA`, `API`, `WEB`, `MOB`, `DSK`, `LLM`, `UPL`, `DOS`, `INF`, `CI`,
`BL` (business logic), `X` (cross-cutting / infrastructure as used by a multi-agent audit), `CH` (attack chains).
(`PB-…` IDs name playbook techniques, not findings.) In a multi-agent audit
each agent gets its own prefix so IDs never collide.

## The report

Use `templates/audit-report.md`. Required sections, in order:

1. **Summary for the owner** (5 lines): worst issues in plain words, what to do today, decisions needed.
2. **Scope and method:** what was audited, what was excluded, tools and versions, date, who audited, rules of
   engagement followed.
3. **System overview:** type, stack, trust boundaries, data flows (short).
4. **Findings table:** ID, severity, confidence, title, location, status.
5. **Attack paths:** chains, their links and the cheapest break.
6. **Findings in detail** (`templates/finding.md` per finding), ordered by severity.
7. **Attacker-pass coverage:** each technique found / not found / not applicable / not verified.
8. **Checked and found clean:** by domain, with what was examined.
9. **Not verified:** what could not be checked and why; what would be needed.
10. **Recommended order of work** and decisions for the owner (rotation, downtime, accepted risks).
11. **Appendix:** tool output summaries (redacted), attack-surface table, threat model.

Write for two readers: the owner (plain words, impact, decision) and the developer (file:line, fix, test).

## Status values

`Open` · `In progress` · `Fixed (unverified)` · `Fixed and verified` · `Accepted risk (owner, date, reason)` ·
`False positive (reason)` · `Needs owner action` (rotate a key, change a cloud setting, buy a licence).
