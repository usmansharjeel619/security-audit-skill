# Rate limiting, abuse and denial of service

Maps to: OWASP API4 (Unrestricted Resource Consumption), API6, LLM10, CWE-770/400/307/799/1333.

Active load or DoS testing against live systems is **forbidden** (00). Review limits by reading code, config and
cost models; test locally with small loops against a local instance only.

## What needs a limit

| Resource | Limit to find |
|---|---|
| Login, OTP send/verify, password reset, sign-up, guest creation, invite/join codes, coupon redeem | per account, per IP, per device, per target (email/phone) with backoff or lockout; global cap; **SMS/email sending cost** (SMS pumping, email bombing) |
| Search, list, export, lookup-by-ID/phone (enumeration) | per user and per IP; pagination caps; cost-based limits |
| Expensive endpoints: AI calls, OCR/translate/transcribe, image/PDF/video processing, report generation, geocoding, third-party paid APIs | per user quota **enforced server-side before the cost is incurred**; global budget and kill switch; concurrency limit; queue with bounded size |
| WebSocket/SSE/live streams | max connections per user/IP, max message rate and size, max session length, idle timeout, subscription caps, backpressure, close on token expiry |
| Uploads | size, count, bytes per day per user (22) |
| Request parsing | body size, JSON depth, header size, number of fields, query complexity (GraphQL), regex time (ReDoS), XML expansion |
| Database | query timeouts, pagination, indexes on filtered columns, no unbounded `SELECT *`, transaction/lock time, connection pool limits; `LIKE '%x%'` on large tables; N+1 amplification |
| Background jobs and queues | retry limits with backoff, dead-letter queue, dedupe, max queue length, poison message handling |
| Disk/memory/CPU | log rotation, temp file cleanup, upload dir quotas, backup size, memory caps in containers/systemd (`MemoryMax`), file-descriptor limits |
| Outbound | timeouts and size caps on every outbound request; connection reuse limits; no unbounded retries |
| Email/notification fan-out | per-user and per-target caps, unsubscribe, no open relay of user-supplied recipients |

## Checklist

- **Where the limiter lives:** at the edge (CDN/WAF/proxy) **and** in the app for per-user/per-resource limits. App-level limiters need the **real client IP**: check `trust proxy`/`X-Forwarded-For` handling (spoofable header = limiter bypass; the proxy chain count must be right: Cloudflare → Caddy → app).
- **Storage of counters:** in-memory limiters reset on restart and do not share across processes; fine for one process, state it. Check atomic increment (races let N parallel requests all pass).
- **Per-identity limits beat per-IP alone** (mobile carriers share IPs; attackers rotate IPs). Use both.
- **Response:** 429 with `Retry-After`; no revealing of internal thresholds beyond need; limiter errors fail closed on expensive paths and fail open only on cheap ones (decide deliberately).
- **Lockout as a weapon:** can an attacker lock out a victim (DoS by failed logins)? Prefer progressive delay + per-IP/device component.
- **Quota fairness:** plan limits (daily/monthly) reset correctly, count success and failures consistently, cannot be bypassed by creating guest accounts, changing device ID, or replaying with different casing/whitespace of the identifier.
- **Amplification:** one small request triggers large work (batch endpoints, GraphQL aliases, "translate this 10 MB document", recursive expansion).
- **Timeouts everywhere:** server request timeout, DB statement timeout, outbound timeout, WebSocket ping/pong. Slowloris: reverse proxy read/header timeouts.
- **Resource exhaustion on the host:** disk fills (logs, uploads, backups, DB WAL), memory leaks, unbounded caches, zombie processes; monitoring and alerts exist.
- **Edge protections:** CDN DDoS protection and its limits (e.g. request time limits), WAF rules, bot management, origin IP not exposed (origin reachable directly bypasses the CDN: firewall to CDN ranges or use tunnels/mTLS).
- **Cost controls:** cloud budgets/alerts, API quotas, per-key spend caps (owner actions); a documented "stop the bleeding" switch.
- **Observability:** metrics on 429/401/5xx, per-user usage, anomaly alerts.

## How to review

grep for `rateLimit`, `limiter`, `throttle`, `slowDown`, `max:`; list which routes are covered and which are not (diff against the attack-surface table); read the limiter's key function (IP? user? both?) and store; read quota code for atomicity (single SQL `UPDATE ... WHERE used < limit` vs read-modify-write).

## Fix and regression tests

Add limiter middleware with per-route policies, atomic quota counters, caps, timeouts. Tests: N+1 requests in a loop
against the local app produce 429; parallel requests do not exceed quota (Promise.all test); spoofed
`X-Forwarded-For` does not reset the limit; oversize body/JSON depth rejected; the provider/fake is not called after
quota exhaustion.
