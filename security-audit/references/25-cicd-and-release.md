# CI/CD, build and release pipelines

Maps to: OWASP CI/CD Top 10, SLSA, GitHub Actions hardening guide, CWE-829/494/78/522.

A pipeline holds your secrets and can ship code to every user: it is production. Review `.github/workflows/*`,
`.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`, `bitbucket-pipelines.yml`, `.circleci/`, `eas.json`,
`fastlane/`, release/deploy scripts, `Makefile`s and `package.json` scripts.

## GitHub Actions checklist

| Check | Why / what good looks like |
|---|---|
| **Third-party actions pinned to a full commit SHA** (`uses: org/action@<40-hex>  # v1.2.3`), not tags/branches | tags can be moved; `actions/*` first-party pins are Low, third-party are Medium |
| **`permissions:` least privilege** at workflow and job level (`contents: read` default; no `write-all`; `id-token: write` only for OIDC jobs) | limits what a compromised step can do with `GITHUB_TOKEN` |
| **`pull_request_target` / `workflow_run` / `issue_comment` triggers** | run with secrets/write token in the context of the base repo; **never** check out and run PR head code (`ref: ${{ github.event.pull_request.head.sha }}`) or build scripts from forks there |
| **Script injection** | untrusted `${{ github.event.* }}` values (`title`, `body`, `head_ref`, `commit message`, `label`, `author email`) interpolated into `run:` or `github-script`; pass via `env:` and quote |
| **Secrets handling** | secrets only where needed, scoped to environments with required reviewers; not echoed/printed; not passed on command lines; `::add-mask::` for derived secrets; no secrets in artefacts/caches/logs; fork PRs do not get secrets |
| **Self-hosted runners** | not used for public repos/forks; ephemeral; isolated network; no persistence of workspaces; patched |
| **Checkout** | `persist-credentials: false` where later steps run untrusted code; shallow where possible |
| **Caches and artefacts** | cache poisoning across branches/forks; artefacts containing secrets; retention; no `.env` uploaded |
| **Environments and approvals** | production deploys require manual approval/protected environment and a protected branch; branch protection (reviews, status checks, signed commits optional); CODEOWNERS for workflows and deploy files |
| **OIDC over long-lived cloud keys** | no static cloud credentials in secrets; trust policy restricted to repo/branch/environment |
| **Dependencies in CI** | `npm ci --ignore-scripts` where feasible, lockfile enforced, `curl | sh` installers pinned and checksum-verified; setup actions pinned |
| **Tests and scans in CI** | typecheck, unit/integration tests, secret scan, SCA, SAST, container/IaC scan; failing gates block merge |
| **Release integrity** | signed tags/artefacts, provenance (SLSA/attestations), checksums published; build from a clean tagged commit |
| **Notifications and logs** | logs scrubbed; failure messages do not echo secrets; log retention |
| **Concurrency and triggers** | `on: push` to all branches with deploy steps; scheduled workflows on forks; `workflow_dispatch` inputs validated |

Run `scripts/scan.py workflows <project>`, `actionlint`, `zizmor` or `pinact` when installed. The helper reports
`pwn-request` (a privileged trigger that fetches pull-request code) and `script-injection` (outsider-controlled event
text in `run:` or `script:`), plus lower-severity expressions to review. It reads text line by line and does not follow
reusable workflows, job outputs or artefacts: trace those by hand (playbook `PB-CI-1`, `PB-CI-2`, `PB-CI-5`).

## Other CI systems

GitLab: protected variables/branches, masked variables, `include:` from remote URLs pinned, runners tags; Jenkins: script approvals, credentials binding, plugin updates, anonymous read off; CircleCI/Azure: contexts/variable groups restricted, forks do not get secrets.

## Build and deploy scripts

- No secrets in script arguments or echoed output; read from env/secret store; `set -euo pipefail`.
- Deploy steps authenticate with a dedicated, least-privilege deploy key/user (not root, not a personal key); `known_hosts` pinned; no `-o StrictHostKeyChecking=no`.
- Tests run before deploy and failure stops the deploy; rollback documented; deploy does not overwrite server-only secrets/data.
- Build reproducibility: pinned toolchain versions, lockfile, no network fetches of unpinned scripts at build time.
- Mobile release: signing keys in CI secrets/EAS credentials, not repo; store upload keys scoped; OTA update publishing access restricted (who can push JS to every phone).
- Package publishing: 2FA, scoped tokens, provenance, `files` allowlist so `.env`/tests/keys are not published (`npm pack --dry-run`).
- Docker image publishing: scanned, signed, tags immutable, non-root.

## Evidence and rating

Unpinned third-party action in a workflow with secrets: Medium. `pull_request_target` + untrusted checkout: Critical.
Script injection reachable by any GitHub user (issues/PRs): High. Missing `permissions` with a default read-write token
on a repo that publishes releases: Medium. Self-hosted runner on a public repo: High.

## Fix and regression tests

Pin actions with `pinact`/Dependabot (`github-actions` ecosystem keeps SHAs updated), add `permissions`, move
untrusted values to `env`, add a workflow lint job (`actionlint`, `zizmor`) and a secret scan; protect branches and
environments (owner action in repository settings). The lint job is the regression test.
