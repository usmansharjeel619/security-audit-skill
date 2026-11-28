# API security (REST, GraphQL, gRPC, WebSocket)

Maps to: OWASP API Security Top 10 (2023), ASVS V13, CWE-285/639/770/200/918.

Authentication, authorisation, injection, upload, rate-limit and business-logic details live in 12, 13, 14, 22, 23,
26. This file is the API-specific lens and the API Top 10 table.

## OWASP API Top 10 (2023) mapping

| # | Risk | What to check | See |
|---|---|---|---|
| API1 | Broken Object Level Authorization | every `:id` and body ID checked against the caller | 13 |
| API2 | Broken Authentication | token handling, OTP, reset, keys, WebSocket auth | 12 |
| API3 | Broken Object Property Level Authorization | excessive data exposure and mass assignment: responses and inputs allowlisted per role | 13 |
| API4 | Unrestricted Resource Consumption | rate limits, body/page/batch size caps, timeouts, per-user and per-IP quotas, paid-API cost caps, expensive queries | 23 |
| API5 | Broken Function Level Authorization | admin/privileged routes, method-level checks | 13 |
| API6 | Unrestricted Access to Sensitive Business Flows | sign-up, OTP send, referral, coupon, purchase, scraping, AI generation abuse | 26 |
| API7 | Server-Side Request Forgery | URL-taking parameters, webhooks, importers | 14 |
| API8 | Security Misconfiguration | CORS, headers, verbose errors, debug routes, default creds, open admin, TLS, unneeded HTTP methods | 18, 24 |
| API9 | Improper Inventory Management | old API versions, undocumented/shadow/test routes, staging with prod data, deprecated endpoints still live | below |
| API10 | Unsafe Consumption of APIs | trusting third-party responses (AI, payment, webhooks): validate, size-limit, timeouts, TLS | 14, 21 |

## API checklist

- **Inventory:** compare the route table in code, OpenAPI/Postman, reverse-proxy routes, mobile/web client calls and docs. Anything in one but not the others is shadow or dead API. Versioning policy; old versions retired; staging and test hosts not public with real data.
- **Transport and framing:** HTTPS only (redirect/HSTS), HTTP methods restricted per route (`OPTIONS`/`TRACE` handled), `Content-Type` enforced (JSON only where expected), request size limits, strict JSON parsing, no reflected content types.
- **Responses:** consistent error format with no internals; no sensitive fields; `Cache-Control: no-store` on private data; pagination limits (max page size); stable ordering; no verbose object dumps.
- **Authn/authz on every route:** central middleware ordered before routes; health/metrics/docs endpoints (`/health`, `/metrics`, `/debug`, `/swagger`, `/docs`, `/graphql` introspection, `/admin`, `/.env`, `/actuator`) protected or absent in production.
- **GraphQL:** introspection and GraphiQL off in production (or authenticated); depth and complexity limits; query cost and batching limits (alias/batch abuse for brute force); field-level authorisation; persisted queries where possible; no unauthenticated mutations; errors not leaking resolvers.
- **gRPC/Protobuf:** reflection off in production; per-method auth interceptors; message size limits; TLS/mTLS.
- **WebSocket/SSE:** authenticated at the handshake; origin check; per-message authorisation; message size and rate limits; subscription limits; heartbeat/idle timeouts; backpressure; no unvalidated message "type" dispatch to privileged handlers; closing on token expiry; no secrets in query strings that get logged.
- **Webhooks (incoming):** signature verification with the provider's scheme, timestamp window, idempotency keys, no trust of body-only fields; (outgoing): SSRF-safe, signed, retried with limits.
- **Idempotency and concurrency:** repeated or parallel requests do not double-spend credits, double-apply coupons or create duplicates (see 26); use unique constraints and transactions.
- **CORS** (see 18): no `*` with credentials, no reflecting arbitrary `Origin`, allowlist exact origins.
- **Third-party API consumption:** secrets on the server only; timeouts; response validation; circuit breaker; cost caps and alerting; do not forward the user's raw input into privileged downstream calls unchecked.
- **Documentation and SDKs:** no real keys, tokens or customer data in examples; public docs do not expose internal-only endpoints.
- **Security headers for APIs:** `X-Content-Type-Options: nosniff`, `Cache-Control`, `Content-Security-Policy: default-src 'none'` on JSON where browsers may render, `Strict-Transport-Security`.
- **Observability:** per-route metrics, alert on 401/403/429 spikes, request IDs; no PII in logs (16).

## Testing (local or authorised staging)

Take the route table and run the matrix: each route × {anonymous, user A, user B, admin} × {valid, malformed,
oversized, wrong content type}. Record status codes; anything unexpected is a lead. Try verb tampering (`PUT` on a
`GET` route), parameter pollution (`?id=1&id=2`), and content-type switching (JSON → form → XML).

## Regression tests

An integration test per route for each actor; schema tests for response shape; rate-limit tests; size-limit tests;
a CI check that every registered route is in the authorisation table (fails when a new route is added without a policy).
