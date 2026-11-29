# Dependencies, SCA and supply chain

Maps to: OWASP A06 (vulnerable and outdated components), A08 (software and data integrity), SLSA, CWE-1104/829.

## Inventory

- Every manifest and lockfile: `package.json` + `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `requirements.txt`/`poetry.lock`/`Pipfile.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, `pom.xml`/`gradle.lockfile`, `Podfile.lock`, `pubspec.lock`. Several per repo is normal (backend, app, tools).
- Lockfile committed and consistent with the manifest? (No lockfile = unpinned builds = finding.)
- Direct vs transitive; runtime vs dev/build. Native modules and postinstall scripts.

## Vulnerabilities (SCA)

- Run: `npm audit --omit=dev` (runtime) and `npm audit` (all); `osv-scanner scan -r .`; `pip-audit`; `cargo audit`; `govulncheck ./...`; `trivy fs .`.
- Offline fallback: read lockfile versions of the top runtime dependencies (web framework, auth/JWT, ORM/DB driver, XML/YAML/archive/image parsers, HTTP client, WebSocket, markdown/HTML sanitiser, crypto) and check them against GitHub Advisory Database / osv.dev.
- For each advisory: is the vulnerable function used? Is the input attacker-controlled? Does the app run it at runtime or only at build/test? Is a fixed version available within semver range? Rate by reachability, not by the advisory's headline score.
- Group by root package; one finding per vulnerable package with all advisories listed.
- EOL runtimes and frameworks (Node, Python, Java, Android target SDK, iOS minimum, Expo/React Native SDK age): unsupported = no security patches.

## Supply-chain risks

| Check | Why |
|---|---|
| Typosquats / suspicious packages, unfamiliar maintainers, packages with install scripts (`preinstall`, `postinstall`), recently transferred packages | malicious packages run code at install |
| Dependency confusion: private package names resolvable from the public registry; `.npmrc`/`pip.conf` scoping | attacker publishes the same name publicly |
| Unpinned or `latest`/`*`/git-URL/tarball-URL dependencies; `^`/`~` without lockfile | unreviewed code arrives silently |
| `npm ci` vs `npm install` in CI and deploy; `--ignore-scripts` where possible | reproducible, no surprise scripts |
| Integrity hashes present in lockfile (`integrity`, `--require-hashes`) | tamper detection |
| Abandoned packages (no release in 2+ years, archived repo) on a security-critical path | no one fixes the next CVE |
| Vendored or copied third-party code with no version record | invisible to scanners |
| Docker base images: pinned digest, official, minimal, patched; `apt-get upgrade` in build | image CVEs and drift |
| GitHub Actions / CI plugins pinned to commit SHA (see 25); package registries with 2FA and provenance | pipeline is part of the supply chain |
| Build and release: who can publish; signing; reproducibility; SBOM | integrity of what ships |
| Mobile: SDKs (ads, analytics, crash) request permissions and send data (see 19, 16); version and vendor trust | third-party code runs with app privileges |
| Browser: third-party scripts without SRI; tag managers; CDN-hosted libraries | script tag = full page control |

## Fix

Upgrade the smallest range that fixes it (patch/minor first; list breaking majors for the owner); replace
abandoned packages; remove unused dependencies; pin and commit lockfiles; add Dependabot/Renovate with grouped,
reviewed updates; add `npm audit --omit=dev --audit-level=high` (or osv-scanner) to CI; enable lockfile-only installs
(`npm ci`); add SBOM generation. Regression test: CI fails on new High/Critical runtime advisories; a test that
exercises the fixed code path with the previously malicious input where the advisory describes one.

## Review the dependency fix itself

An upgrade brings in new third-party code, so it is a supply-chain change too.

- Do not force a **major-version override** (`overrides`, `resolutions`) or install a version **published within the last
  two weeks** just to silence a **Moderate advisory in build tooling**. Record it as accepted or deferred (30) with the
  reason and a review date, and take the fix when the parent package adopts it.
- Check publish dates before installing, also for the new transitive versions in the lockfile diff:
  `npm view <package> time --json` (other registries show release dates on the package page or API).
- Read the lockfile diff for unexpected packages, new install scripts and changed registry URLs. Then build, test and
  run what the dependency is used for.
- A High or Critical reachable at runtime whose only fix is very new or a major version: give the owner the trade-off
  and let them decide.

## Evidence

Package, installed version, advisory ID (GHSA/CVE), affected range, fixed version, reachable? (yes/no/unknown and why), tool + version, date of the advisory data. Advisory data ages in days: record the date.
