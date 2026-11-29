# Authentication and session management

Maps to: OWASP A07, ASVS V2/V3, API2:2023 (Broken Authentication), MASVS-AUTH, CWE-287/306/384/640/1462–1464.

## Identity and credentials

- **Methods in use:** passwords, email/SMS one-time codes (OTP), magic links, social/OAuth/OIDC sign-in, API keys, device/guest accounts, SSO/SAML, biometrics, passkeys. List every one and every "recovery" path: all are login paths.
- **Passwords:** hashed with Argon2id, scrypt, bcrypt (cost ≥ 10–12) or PBKDF2 with high iterations (≥ 600k SHA-256); per-user salt; never reversible encryption; constant-time compare; minimum length ≥ 8–12, no composition theatre, allow long passphrases; check against breached-password list where practical; no truncation; no password in URL, logs or analytics.
- **OTP/magic codes:** ≥ 6 random digits from a CSPRNG (`crypto.randomInt`, not `Math.random`), short expiry (5–15 min), single use, bound to the account and purpose, stored hashed, attempt limit per code and per account (lockout or backoff), resend limit and cooldown, no code in the response body, same response for existing and unknown accounts (user-enumeration), rate limit per IP and per target (SMS pumping and email bombing cost money and annoy users).
- **Account recovery:** reset tokens random ≥ 128 bits, hashed at rest, expire quickly, single use, invalidate sessions after reset; no security-question answers; email change requires re-auth and confirmation to old and new address.
- **Guest/anonymous accounts:** can they escalate, merge, claim someone else's identity, bypass limits by creating many guests? Is guest creation rate-limited and device-bound?
- **Social/OAuth:** `state` and PKCE used; redirect URI exact-match allowlist; ID token signature, `iss`, `aud`, `exp`, `nonce` verified server-side (never trust a client-sent profile); account linking by verified email only; no auto-merge on unverified email.
- **API keys / service credentials:** hashed at rest, scoped, rotatable, revocable, prefix for identification, shown once, not in URLs.
- **MFA:** offered for admin and sensitive actions; cannot be bypassed via recovery or alternate endpoint; backup codes hashed.
- **User enumeration:** login, register, reset, OTP-send and timing differences reveal whether an account exists.

## Tokens and sessions

- **Server sessions:** ID ≥ 128 bits random, rotated on login and privilege change, invalidated on logout and password change, idle and absolute timeouts, stored server-side, bound loosely to user.
- **JWT/bearer tokens:** algorithm pinned on verify (reject `none`, no RS/HS confusion); strong secret (≥ 256-bit random) or asymmetric key; `exp` short (minutes–1 hour for access), `iss`/`aud` checked; claims not trusted for authorisation without server check; refresh tokens rotated, stored hashed, revocable, reuse detection; no sensitive data in payload (it is only encoded); key rotation (`kid`); revocation story (deny-list or short life plus server-side session record).
- **Where tokens live:** web: `HttpOnly; Secure; SameSite` cookie preferred over `localStorage` (XSS-readable); mobile: Keychain/Keystore (SecureStore), not AsyncStorage/SharedPreferences plaintext; desktop: OS credential store. Never in URLs, logs, crash reports or analytics.
- **Cookies:** `Secure`, `HttpOnly`, `SameSite=Lax|Strict` (or `None` only with CSRF defence), narrow `Domain`/`Path`, `__Host-` prefix where possible.
- **WebSocket/live channels:** authenticated at upgrade (not via a token in a URL that is logged), re-validated on expiry, origin checked for browsers, authorisation per message, limits per connection.
- **Logout and revocation:** server-side invalidation really kills the session/refresh token; "log out everywhere"; password change and account deletion revoke tokens; device list for sessions.
- **Brute force and credential stuffing:** per-account and per-IP throttling, progressive delay or lockout (with unlock path that is not a DoS vector), CAPTCHA/step-up on abuse, alerts on bursts.
- **Timing and comparison:** `crypto.timingSafeEqual`/`hmac.compare_digest` for secrets and MACs.
- **Default and test accounts, backdoors, debug login routes, master OTPs ("123456 works in dev") left enabled in production:** grep for `NODE_ENV`, `DEBUG`, `skipAuth`, `bypass`, `devOtp`, `magic`.

## How to test (locally or on authorised staging)

Call each protected endpoint with: no token, expired token, token for user B, tampered signature, `alg:none`, a token of
another audience, a revoked token. Expect 401/403 consistently. Request OTP twice, guess wrong N times, reuse a code,
use a code for another account. Reset password and confirm old sessions die.

## Fix and regression tests

Central auth middleware with deny-by-default; shared helpers for OTP and token verification; tests for each bad-token
case, OTP expiry/reuse/attempt limit, enumeration-equal responses, logout invalidation, timing-safe compare usage.
