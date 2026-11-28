# Web security (websites, web apps, browser-facing APIs)

Maps to: OWASP Top 10 (2021/2025 editions), ASVS V1/V3/V14, CWE-79/352/346/1021/601/693.

## OWASP Top 10 quick map (where each is covered)

A01 Broken Access Control → 13 · A02 Cryptographic Failures → 15, 16 · A03 Injection (incl. XSS) → 14 · A04 Insecure Design → 01, 26 · A05 Security Misconfiguration → this file, 24 · A06 Vulnerable Components → 11 · A07 Identification and Authentication Failures → 12 · A08 Software and Data Integrity Failures → 11, 25 · A09 Logging and Monitoring Failures → 16, 23 · A10 SSRF → 14.

## Checklist

### Transport
- HTTPS everywhere, HTTP → HTTPS redirect, modern TLS (1.2+), valid chain, HSTS (`max-age ≥ 15552000; includeSubDomains`, `preload` only if committed), no mixed content, secure cookies only.

### Security headers (check the **response the user actually gets**, via the proxy/CDN, not just app code)

| Header | Target |
|---|---|
| `Content-Security-Policy` | no `unsafe-inline`/`unsafe-eval` for scripts if feasible (nonces/hashes), `default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `frame-ancestors` set, `form-action` set; report-only first when introducing |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` or stricter |
| `Permissions-Policy` | disable unused features (camera, microphone, geolocation, payment…) |
| `X-Frame-Options` / `frame-ancestors` | `DENY`/`SAMEORIGIN` unless embedding is a feature |
| `Cross-Origin-Opener-Policy` / `-Resource-Policy` / `-Embedder-Policy` | set where isolation helps |
| `Cache-Control` | `no-store` on authenticated/private responses |
| `Server`/`X-Powered-By` | remove version detail (Low) |

### Cookies
`Secure`, `HttpOnly` for session cookies, `SameSite=Lax` default (`Strict` for sensitive), `__Host-` prefix, minimal `Domain`/`Path`, sensible expiry; no sensitive data in cookie values.

### CORS
- No `Access-Control-Allow-Origin: *` together with credentials (browsers block it, but misconfig often reflects `Origin` instead: **reflecting any origin with `Allow-Credentials: true` is High**).
- Exact origin allowlist; `null` origin not allowed; preflight methods/headers minimal; `Vary: Origin`.
- For token-in-header APIs (no cookies), wildcard CORS is lower risk: say so, and rate it on the data exposed.

### CSRF
State-changing requests authenticated by **cookies** need CSRF defence: `SameSite`, anti-CSRF tokens (synchroniser or double-submit with signed value), `Origin`/`Referer` verification, custom header requirement; never state change on `GET`. APIs authenticated by `Authorization: Bearer` headers (not cookies) are not CSRF-prone, but check no cookie fallback exists.

### XSS and DOM
Auto-escaping templates; no raw HTML sinks (see 14); sanitise rich text with a maintained library; URL attributes validated (`https:`/`mailto:` only); `postMessage` origin checks; no secrets in the DOM; Trusted Types where possible; user-generated content in `<iframe>`/`srcdoc`/SVG; markdown rendering with HTML disabled or sanitised; JSON embedded in HTML escaped (`</script>`).

### Clickjacking, redirects, open forms
`frame-ancestors`; validated redirect targets; `target="_blank"` with `rel="noopener noreferrer"`; autocomplete off for OTP and sensitive fields where appropriate.

### Client-side secrets and logic
No server secrets in the bundle (see 10); source maps not published in production unless intended; admin routes not "hidden" client-side; feature flags and prices not trusted from the client; `localStorage` token risks (12).

### Third-party content
Scripts/styles from CDNs with Subresource Integrity; tag managers reviewed; analytics/ads domains listed in the privacy notice; third-party iframes sandboxed (`sandbox`, `allow` minimal).

### Subdomains and DNS
Dangling DNS (subdomain takeover), forgotten staging/admin hosts, wildcard certificates scope, `security.txt`, email authentication records (SPF, DKIM, DMARC) for the domain.

### Error pages and discoverability
Custom error pages without internals; no directory listing; no `.git/`, `.env`, `.DS_Store`, backup files (`*.bak`, `*.old`, `*.zip`), `phpinfo`, `server-status`, source maps, Swagger/GraphQL playground exposed (check *from the proxy config*, not by probing production without permission).

### Frameworks (quick pointers)
React/Vue/Angular: avoid `dangerouslySetInnerHTML`/`v-html`/`bypassSecurityTrust`; Next.js/Nuxt: server-only env vars, `NEXT_PUBLIC_` exposure, API route auth, image optimiser domain allowlist (SSRF), middleware auth coverage; Express/Hono/Fastify: `helmet`-equivalent headers, body limits, `trust proxy` set correctly (rate-limit by real client IP), error handler; Django/Rails/Laravel: `DEBUG=False`, `ALLOWED_HOSTS`, secret key, CSRF middleware on, mass assignment.

## Testing

Read the proxy and app config for headers, cookies and CORS. On your own staging/local copy: `curl -I`, check cookies in devtools, try a cross-origin fetch with credentials from a test page, try a form post from another origin, inject a marker into each stored field, try framing the page, and run ZAP baseline (passive) if the owner approves it for that host.

## Regression tests

Header test in the integration suite (assert on each header on key routes); CORS tests (allowed origin, disallowed origin, credentials); CSRF test (request without token rejected); XSS test (stored markup comes back escaped); cookie-flags test.
