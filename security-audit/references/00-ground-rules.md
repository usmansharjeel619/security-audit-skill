# Ground rules and rules of engagement

These apply to every phase. If a rule conflicts with a request, stop and ask the owner.

## Authorisation and scope

- Audit only what the owner has put in scope. Write the scope into the report: repositories, folders, branches,
  environments, hosts.
- **No live attacks without written authorisation for that exact target.** Static review and local testing are always
  allowed. A staging copy the owner controls may be tested with a written go-ahead. Production is not tested actively;
  the one exception is a narrow, read-only, rate-limited verification of the owner's own system that they name in
  writing, using their own test accounts (`42-safe-verification.md`). Third-party systems (cloud providers, payment
  gateways, AI vendors, customers' servers) are never tested, whoever asks.
- **Thinking like an attacker does not change these rules.** The playbook exists to find and fix weaknesses in the
  owner's own project: describe techniques and checks, do not build weapons.
- Passive checks of a public site (reading `robots.txt`, response headers, TLS configuration with one request each) are
  low risk, but still need the owner's go-ahead when the site is not clearly the owner's own.
- Do not use real customer data. If you meet it, stop reading it, note where it is, and report the exposure.

## Forbidden, always

- Denial of service, load tests, brute force, password spraying or credential stuffing against any live system.
- Destructive tests: deleting, corrupting or overwriting data, running migrations against a real database, fuzzing a
  live service.
- Exfiltration: copying databases, secrets or personal data out of the environment, or sending them to any online
  service (including pasting into a chat, issue tracker or online scanner).
- Social engineering, phishing or physical tests.
- Using a found credential to log in anywhere. Finding it is the finding; using it is out of scope unless the owner
  explicitly authorises a validation step.
- Exploits that persist or spread. Proof of concept must be minimal and harmless (for example reading your own test
  account's data through another test account).

## Secrets and personal data in your own output

- Never print, log, paste or commit a secret value or personal data. Evidence is `path:line`, the rule name, the value
  length and a short fingerprint (first 8 hex characters of SHA-256). Scrub screenshots and logs the same way.
- When a command might print a secret (`cat .env`, `env`, `git log -p`), pipe it through a filter or use the helper
  script. If a secret appears in your output by accident, say so in the report and treat it as exposed.
- Never put findings that contain exploit detail for an unfixed Critical/High into a public place (public issue,
  public repo, public gist). Reports go to the owner only.

## Changing the project

- Read-only until the fix phase. `git status` first; do not touch files another person or agent has changed or
  claimed.
- In the fix phase: one finding at a time, smallest change, tests first, nothing outward-facing without approval
  (push, deploy, publish a package, rotate a key in a live service, run a migration, delete data or history).
- Back up before any change that cannot be undone from git (data, server config).

## Honest reporting

- Separate: **code written · automated tests passed · deployed · verified live**. Do not blur them.
- State confidence. A guess is "Possible", not "Confirmed".
- List what was not verified, and why.
- Do not pad the report with theoretical or best-practice noise to look thorough; do not hide an inconvenient finding.
- Do not claim compliance (GDPR, PCI, SOC 2, HIPAA) from a code review; say what was and was not examined.
