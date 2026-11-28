# Attack-surface inventory: <project>

One row per entry point. "Reachable by": anonymous / any user / role X / internal. Audit anonymous and any-user rows
that write, spend money, call paid APIs, send messages or touch files first.

| # | Entry point (route / socket / link / IPC / CLI / job / webhook) | Method | Reachable by | Auth check | Ownership / role check | Inputs (and validation) | Side effects (writes, cost, external calls, files) | Implemented in | Audited? (finding IDs or "clean") |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `POST /v1/auth/login` | POST | anonymous | none (by design) | n/a | email, code (schema) | session issue, email send | `src/routes/auth.ts:42` | |

Other surfaces to list: environment variables and config files, deep links and URL schemes, exported Android components,
Electron IPC channels, scheduled jobs and timers, admin scripts, debug/health/metrics endpoints, webhooks (incoming and
outgoing), file parsers, third-party SDK initialisers, CI triggers, deploy and backup scripts.
