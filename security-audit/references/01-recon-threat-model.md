# Phase 1: detect, model, inventory

Goal: in under an hour of reading, know what the project is, where untrusted input enters, what is worth stealing, and
which reference files to load. Output: a threat model and an attack-surface table (`templates/`).

## 1. Detect project type(s) and stack

Run `python3 scripts/scan.py detect <project>`; then confirm by hand.

| Signal | Type | Domains to load |
|---|---|---|
| `package.json` with express/hono/fastify/koa/nest, `server.*`, routes | HTTP API / backend | 12 13 14 17 23 |
| `next`, `nuxt`, `vite`, `react`, `vue`, HTML templates, `public/` | Website / web app | 12 14 18 |
| `AndroidManifest.xml`, `build.gradle`, `Info.plist`, `Podfile`, `pubspec.yaml`, `app.json` (Expo), `metro.config.js` | Mobile | 19 (+ 16) |
| `electron`, `tauri.conf.json`, `.csproj` WPF/WinForms, Qt, Swift macOS | Desktop | 20 |
| `Dockerfile`, `docker-compose.yml`, `*.tf`, `Chart.yaml`, `*.service`, `Caddyfile`, `nginx.conf`, deploy scripts | Infrastructure | 24 |
| `.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml` | CI/CD | 25 |
| `bin` entry in a manifest, `main()` with argv, a published package | CLI / library | 27 |
| model SDKs (`openai`, `anthropic`, `@google/genai`, `vertexai`, `langchain`), prompts, embeddings | LLM / AI | 21 |
| upload handlers (`multer`, `formidable`, multipart), image/PDF/doc parsing | Uploads | 22 |
| payments, coupons, quotas, roles, referral codes | Business logic | 26 |

Always load 10 and 11 (secrets, dependencies) for any repository.

Read: README, any `AGENTS.md`/`CLAUDE.md`/docs, the manifests, the config loader (every environment variable), the
server wiring file, the route list, the database schema and migrations, the auth module, and the deploy files.

## 2. Trust boundaries and data flows

Draw (text is fine) every hop where data crosses from one trust level to another:

```
[Anonymous internet] -> [CDN/WAF] -> [reverse proxy] -> [app server] -> [database]
[Mobile app] -> [app server] -> [AI provider] / [payment] / [push] / [email/SMS]
[Browser] -> [your API] -> [third party APIs]
[CI runner] -> [registry / cloud / production]
[Developer laptop] -> [git remote] -> [CI]
```

For each hop note: protocol and encryption, who authenticates whom and how, what data classes cross, what is logged.
Typical boundaries: client↔server (never trust the client), user↔user (tenant isolation), user↔admin, app↔third party,
build↔runtime, and internal service↔internal service.

## 3. Assets and attackers

- **Assets:** credentials and tokens, personal data (names, phone, email, location, messages, voice, photos, documents,
  IDs), payment data and entitlements, cloud keys and billable APIs (an AI key is money), code signing keys, the
  database and its backups, availability, reputation.
- **Attackers:** anonymous internet user, registered low-privilege user, a user attacking another user (IDOR, XSS,
  malicious file, impersonation), malicious tenant, abusive free user (cost abuse), compromised dependency or CI
  action, malicious insider, someone with a stolen phone or laptop, an attacker on the same network, a curious
  reverse-engineer of the app binary.

## 4. Threat model (STRIDE, short)

For each major flow or component, ask the six questions and write down only the plausible, impactful threats:

| | Question |
|---|---|
| **S**poofing | Can someone pretend to be another user, service or server? (weak auth, missing TLS validation, forgeable tokens) |
| **T**ampering | Can data be changed in transit or at rest by someone who should not? (no integrity, mass assignment, client-trusted prices) |
| **R**epudiation | Can an action be denied because nothing records it? (no audit log for admin or money actions) |
| **I**nformation disclosure | Can data leak? (IDOR, verbose errors, logs, backups, analytics, AI prompts, debug endpoints) |
| **D**enial of service | Can one request or one user exhaust CPU, memory, disk, money or a quota? |
| **E**levation of privilege | Can a user become admin or reach another tenant's data? |

Rank by impact × likelihood. The top five threats decide the order of the audit.

## 5. Attack-surface inventory

Fill `templates/attack-surface.md`. One row per entry point: route or channel, method, auth required, role/ownership
check, input fields and validation, side effects (writes, money, external calls, AI cost), file that implements it.
Sources: route registrations, OpenAPI files, `grep` for `app.get|post|use`, WebSocket upgrade handlers, AndroidManifest
`<intent-filter>` and `exported`, `Info.plist` URL schemes and associated domains, Electron `ipcMain.handle`, CLI
parsers, cron/systemd timers, webhooks, queue consumers, admin scripts.

Mark every row **reachable by**: anonymous / any logged-in user / specific role / internal only. Anything anonymous or
any-user that writes, spends money, calls an AI provider, sends email/SMS, or touches files gets audited first.

These attacker positions and the assets above are the starting points and goals of the attacker pass
(`40-attacker-playbook.md`).

## 6. Output of phase 1

- Project type(s) and stack, versions of runtimes and frameworks.
- Trust-boundary diagram, data-flow list with data classes.
- Top threats and the order of the audit.
- Domains selected, tools available, tools missing.
- Items you cannot see (for example the live server, cloud console, app-store settings) → they go to "not verified".
