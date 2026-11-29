# Tools: use them when present, fall back when not

Check what is installed first (`which` / `where` / `--version`). Never install system software without the owner's
approval; prefer running a tool from a container or `npx`/`pipx` in a temp folder. **A tool's output is a lead, not a
finding**: confirm reachability and impact in the code before reporting. Redact secret values from any tool output
before it reaches a report (`gitleaks --redact`, `trufflehog --no-verification` and never `--verify` with live
credentials unless the owner agrees: verification calls the third party with the found secret).

| Need | Preferred tool | Run (read-only) | Fallback when missing |
|---|---|---|---|
| Secrets, working tree | gitleaks, trufflehog (filesystem) | `gitleaks dir . --redact -v` / `trufflehog filesystem . --no-verification` | `scripts/scan.py secrets`; `grep -rEn` for key patterns, `.env*`, `*.pem`, `*.key`, `service_account` |
| Secrets, git history | gitleaks, trufflehog (git) | `gitleaks git . --redact` / `trufflehog git file://. --no-verification` | `scripts/scan.py history`; `git log --all --diff-filter=A --name-only` then `git log -p -S<pattern>` |
| SAST (code patterns) | semgrep, CodeQL, bandit (Python), gosec (Go), brakeman (Rails), eslint-plugin-security | `semgrep scan --config p/default --metrics off .` (no login; `--config auto` needs metrics on, so name a config) | manual review with the domain checklists; `grep` for dangerous sinks (see 14) |
| Dependencies / SCA | `npm audit`, `pnpm audit`, `yarn npm audit`, `pip-audit`, `cargo audit`, `govulncheck`, `bundler-audit`, `composer audit`, OWASP dependency-check, osv-scanner | `npm audit --omit=dev --json` · `osv-scanner scan -r .` · `pip-audit -r requirements.txt` | read lockfiles; check versions against advisories (GitHub Advisory DB / osv.dev) for the top direct dependencies; `npm ls --all` |
| Licenses | `license-checker`, `pip-licenses`, `cargo deny` | per tool | manifest `license` fields |
| Containers / IaC | trivy (fs, image, config), checkov, tfsec, kics, hadolint, kube-linter, `docker scout` | `trivy fs --scanners vuln,secret,misconfig .` · `hadolint Dockerfile` · `checkov -d .` | the checklist in 24 against each Dockerfile / manifest / `.tf` |
| GitHub Actions | actionlint, zizmor, `pinact` | `actionlint` · `zizmor .github/workflows` | `scripts/scan.py workflows`; checklist in 25 |
| Mobile (static) | MobSF, apkleaks, jadx, apktool, `aapt`, `apksigner` | `aapt dump badging app.apk` · MobSF static analysis (local container) | read `AndroidManifest.xml`, `Info.plist`, gradle files, `network_security_config.xml`, and grep the bundle for URLs and keys (see 19) |
| Mobile (dynamic) | frida, objection, mitmproxy, adb | only on an owner's test device and build | list as "not verified" |
| Web (dynamic, local copy; own staging only with written go-ahead) | OWASP ZAP baseline, nuclei (safe templates), `curl -I`, securityheaders-style header read | `zap-baseline.py -t <local-copy-url>` | read the proxy and app config for headers/CORS/cookies (18) |
| TLS | testssl.sh, sslyze, `openssl s_client` | passive handshake test on the owner's host only | read proxy config |
| LLM | garak, promptfoo (own prompts and test keys) | red-team suite against a test deployment | manual prompt-injection test cases (21) |
| SBOM | syft, cyclonedx-npm, `npm sbom` | `syft dir:.` | list direct deps from manifests |
| Secrets in binaries | `strings`, `apkleaks`, `trufflehog` on the unpacked bundle | | `unzip -p app.apk` + `grep -a` for patterns |

## How to run tools safely

- Point dynamic tools at an isolated local copy; exact commands, safety flags and sample rules are in
  `42-safe-verification.md`.
- Run from the project root, output to a folder outside the repo (for example `../audit-out/`); never write scanner
  output into the repository (it can contain secrets).
- Do not use cloud-based "paste your code" scanners for private code or secrets.
- `npm audit` talks to the npm registry (reads the lockfile only); it is allowed. Do not run `npm install` scripts of
  an untrusted project on a machine with credentials; prefer `npm ci --ignore-scripts` in a throwaway folder.
- Record each tool's version and command in the report ("Tools used"), and each missing tool under "Not verified".

## Triage rules for scanner output

1. Confirm the vulnerable code or package is actually used and reachable (dev-only dependencies and build tools matter
   far less than runtime ones).
2. Confirm the version in the lockfile, not just `package.json`.
3. Check for an existing mitigation (framework default, WAF, input validation upstream).
4. Merge duplicates (one root cause = one finding with many locations).
5. Downgrade or drop test fixtures, example values, documentation placeholders, and public-by-design keys (see 10).
