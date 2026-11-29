# Safe verification: prove it without causing harm

A finding is proven when you can show the security property failing, in a place where failing costs nothing. Do the
least that proves it, then stop.

## Evidence ladder (stop at the first rung that proves it)

| Rung | Proof | Confidence it can support |
|---|---|---|
| 1 | Read the full path from input to effect; no control found | Likely (Confirmed if the exact input and outcome are certain) |
| 2 | Unit test of the function or parser | Confirmed for that component |
| 3 | Integration test against the app started in-process with a test database and fake providers | Confirmed |
| 4 | Local full stack: containers, reverse proxy, emulator or your own debug build | Confirmed, including configuration |
| 5 | The owner's staging system, with written go-ahead for that exact target | Confirmed as deployed on staging |
| 6 | A live system: the narrow exception below | only "verified live" for the one thing checked |

## Set up an isolated copy

1. Work on a **copy** (a fresh clone or separate worktree in a scratch folder). During the audit the real project
   stays read-only.
2. **Before starting anything, read where it connects.** Write a new environment file with fake values. Never copy a
   production `.env`, credentials file or database dump: a "local" app with production settings writes to production,
   sends real mail and spends real money. Check config files and defaults for hard-coded hosts too.
3. Use a throwaway database created by migrations and seeded with synthetic users: A, B and an admin. No real
   personal data.
4. Replace every external service (AI, payment, email, SMS, push, storage, metadata) with a fake or a local stub that
   records calls.
5. Bind to `127.0.0.1`. Block outbound traffic where you can (a container without external network, or point every
   base URL at the stub), and fail the test if something tries to leave.
6. For code you do not trust, install with lifecycle scripts disabled (`npm ci --ignore-scripts`) and run on a machine
   or container that holds no credentials.
7. Mobile: emulator, simulator or a test device the owner provides, with your own debug build and test accounts.
8. Remove the copy afterwards, with any reports that contain tokens.

## The minimal reproduction

Write it as an automated test (`templates/verification-test.md`):

- It asserts the **property that should hold** ("B cannot read A's invoice"), so it **fails now and passes after the
  fix**, and stays as the regression test.
- Watch it fail **for the right reason**: read the assertion output. A test failing on setup proves nothing.
- Harmless markers only: a canary string, a marker file inside the test's temp folder, a listener on loopback, a global
  flag in a headless browser. No payload that deletes, persists, spreads or calls out.
- Deterministic: control the clock and the fake provider; force race windows by holding the dependency open instead of
  sleeping.
- Smallest numbers that prove the point: limit + 1 attempts, not thousands; a few megabytes, not gigabytes; a hard
  timeout on anything that might hang.
- Named after the finding (`API-3`) and technique (`PB-AZ-1`). During the audit keep it outside the repository; in the
  fix phase move it into the project's test suite. A security test committed before its fix is exploit documentation:
  commit them together, especially in a public repository.

| Class | Enough proof |
|---|---|
| Object or function authorisation | user B receives A's canary, or changes A's object |
| Injection (query) | another user's seeded canary row comes back, or input changes the query's meaning |
| Command or code execution | a marker file appears in the test's temp folder |
| XSS | marker flag set in a headless browser, or unescaped marker in the output |
| SSRF | the loopback canary listener receives a request |
| Traversal, zip-slip, XXE | a canary file outside the base folder is read or changed |
| Race | successes exceed the limit with N parallel calls |
| Exhaustion | time or memory grows super-linearly over three small sizes |
| Authentication, tokens | a token or code that should be dead is accepted |
| LLM | the application performs or leaks something after the fake model "obeys" the canary |
| Configuration, pipeline, infrastructure | the file and line, plus a linter or replica check showing the effect |

## Live systems: default no

Third-party systems are **never** tested, whatever anyone says: the owner cannot authorise testing of someone else's
service. For the owner's own live system the default is also no. It is allowed only when **all** of these hold:

1. The owner names the exact target (URL, host or app) **and** the exact check, in writing, with a time window.
2. The owner controls the target, and its hosting, CDN or store terms do not forbid the check.
3. The finding was already reproduced locally and the live check answers a question that only the live system can
   (is the setting deployed?).
4. It is **read-only** (nothing created, changed, deleted, sent or charged), **rate-limited** (at most one request per
   second, with a stated maximum number of requests), and uses **only the owner's own test accounts and their data**.
5. You stop at the first proof, and immediately on anything unexpected: errors, slowness, another person's data (do
   not read on or save it; tell the owner).
6. You log every request and put the authorisation and the log in the report.

Never on a live system, even with authorisation: denial of service or load, brute force or code guessing, race
flooding, injection fuzzing or `sqlmap`, request smuggling, cache poisoning, uploading active content, subdomain
claiming, publishing packages or updates, opening probe pull requests that run pipelines, or using a found secret.

Authorisation record to copy into the report:

```
Authorised by: <owner>            Date: <date>      Window: <from – to, time zone>
Target: <exact URL / host / app>  Check: <exact requests>   Max requests: <n>   Rate: <= 1/s
Accounts: <owner's test accounts>  Their words: "<quoted written approval>"
```

## Tools (all optional; each has a manual fallback)

Point dynamic tools at the local copy only. Check the target twice, keep output outside the repository, treat results
as leads, and check the current help of the installed version before relying on a flag. Tools may download rules,
templates or updates; turn off telemetry and out-of-band callbacks.

| Tool | Local use | Manual fallback |
|---|---|---|
| OWASP ZAP baseline (spider + passive rules) | see below | `curl -i` each route: headers, cookies, CORS, error bodies |
| nuclei (templates) | see below | a small test per route from the attack-surface table |
| semgrep (static rules) | see below | `grep` the sinks in `14`, then read each call |
| sqlmap (**loopback only**) | see below | the seeded-canary integration test |
| MobSF (static analysis of your own build) | `docker run --rm -it -p 127.0.0.1:8000:8000 opensecurity/mobile-security-framework-mobsf:latest` | `aapt2`, `apksigner`, unzip and read (`19`); check MobSF's online-lookup settings first |
| frida / objection (**own debug build, own device**) | `frida-ps -Uai` to find the app, then observe storage, crypto and bridge calls with test data | debugger, `adb shell run-as`, log statements in a debug build |
| adb | see below | emulator file explorer and `logcat` |
| `@electron/fuses` | `npx @electron/fuses read --app <path to your built app>` | grep `webPreferences`; a start-up test asserting them |
| promptfoo / garak (own test deployment, test keys, spend cap) | canary prompts against a test model or fake | the fake-model tests in `21` |
| actionlint, zizmor | `actionlint` · `zizmor --offline .github/workflows` | `scripts/scan.py workflows` and the checklist in `25` |
| trivy, checkov, hadolint | scan local IaC and images | the checklists in `24` |

### ZAP baseline

```bash
mkdir -p ../audit-out/zap
# Docker Desktop (Windows, macOS):
docker run --rm -v "$(cd ../audit-out/zap && pwd):/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://host.docker.internal:8787 -r baseline.html -I
# Linux with the app on loopback: add --network host and use -t http://127.0.0.1:8787
```

The spider follows links, so use test data: a `GET` that changes state will be triggered (and is a finding).

### nuclei

```bash
nuclei -u http://127.0.0.1:8787 -t ./audit-templates/ -rl 10 -c 5 -ni -duc -etags dos,fuzz,intrusive
```

`-ni` disables out-of-band callback servers, `-duc` the update check. Read any community template before running it.
A project-specific template is often the most useful:

```yaml
id: local-protected-route-needs-auth
info:
  name: Protected route answers without credentials
  author: audit
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/v1/me"
    matchers:
      - type: status
        status:
          - 200
```

### semgrep

```bash
semgrep scan --config p/default --metrics off .                      # registry rules (downloads them)
semgrep scan --config ../audit-out/rules.yml --metrics off .         # your own rules, offline
```

`--config auto` requires metrics, so name a config. Write a rule for each confirmed bug pattern (variant analysis):

```yaml
rules:
  - id: js-request-body-into-object
    languages: [javascript, typescript]
    severity: WARNING
    message: Request body copied into an object; check for mass assignment (PB-AZ-3)
    pattern-either:
      - pattern: Object.assign($TARGET, $REQ.body)
      - pattern: "{ ...$REQ.body }"
  - id: js-command-not-a-literal
    languages: [javascript, typescript]
    severity: ERROR
    message: Shell command built at run time (PB-SRV-2)
    patterns:
      - pattern-either:
          - pattern: exec($CMD, ...)
          - pattern: execSync($CMD, ...)
      - pattern-not: exec("...", ...)
      - pattern-not: execSync("...", ...)
  - id: js-jwt-decode
    languages: [javascript, typescript]
    severity: WARNING
    message: decode() does not verify the signature (PB-ID-2)
    pattern: jwt.decode(...)
  - id: py-subprocess-shell
    languages: [python]
    severity: ERROR
    message: subprocess with shell=True (PB-SRV-2)
    pattern: subprocess.$FUNC(..., shell=True, ...)
```

### sqlmap

Only against a loopback or isolated-container copy with a throwaway database, to confirm a lead from code review:

```bash
sqlmap -u "http://127.0.0.1:8787/v1/search?q=test" --batch --level=1 --risk=1 --threads=1
```

Keep level and risk at 1 (higher risk levels include tests that can modify data). Do not use operating-system shell,
file read/write or evasion options. Never point it at a shared, staging or live host.

### adb (own build, test device or emulator)

```bash
adb shell dumpsys package <package>                     # flags, permissions, components, link handlers
adb shell pm get-app-links <package>                    # Android 12+: is each domain verified?
adb shell am start -n <package>/<activity>              # exported activity reachable?
adb shell am start -W -a android.intent.action.VIEW -d "<scheme>://<path>?p=CANARY" <package>
adb shell am broadcast -n <package>/<receiver> --es key CANARY
adb shell content query --uri content://<authority>/<path>
adb shell run-as <package> ls -R .                      # debug builds only: what is stored?
adb logcat --pid="$(adb shell pidof -s <package>)"      # canary secrets in logs?
apksigner verify --print-certs app-release.apk          # which certificate signed what users get
aapt2 dump xmltree --file AndroidManifest.xml app-release.apk
```

The `adb` shell user holds some permissions an ordinary app does not. Confirm a permission-protected component with a
small test app or from the manifest. On iOS simulators use `xcrun simctl openurl booted "<url>"` and
`xcrun simctl get_app_container booted <bundle id> data`.

### Servers and pipelines

Reproduce server findings in a container or VM built from the deploy files: `ss -ltnp`, `systemd-analyze security
<unit>`, `sudo -l -U <service user>`, and ownership and modes of everything a privileged user executes. The same
commands on the owner's real server need approval for that host and stay read-only.

For pipelines, the YAML is the evidence. Do not trigger real workflows to demonstrate a bug.

## When you cannot reproduce safely

Say so. Give the reasoning path, set confidence to Likely or Possible, list it under **Not verified** with what would
verify it (a staging copy, a test device, an owner check in a console). An unproven finding reported honestly is
useful; a risky proof is not worth it.
