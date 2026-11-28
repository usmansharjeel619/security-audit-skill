# Business logic and abuse of intended features

Maps to: OWASP A04 (Insecure Design), API6, ASVS V11, CWE-840/841/362/639/799. No scanner finds these; they come
from understanding what the product is supposed to do and asking how it can be abused.

## Method

1. List the **valuable flows**: sign-up and verification, login/recovery, payments and subscriptions, credits/quotas/plan limits, referral and promo codes, messaging/invitations/contacts, content creation/sharing, AI/translation usage, bookings/orders/inventory, admin approvals, data export/deletion.
2. For each, write the **intended state machine** (states and allowed transitions) and the **invariants** ("credits never go below 0", "a code is used once", "only members read a room", "price comes from the server").
3. Try to break each invariant: skip a step, repeat a step, reorder steps, run steps in parallel, replay an old request, use another user's object, send unexpected values, act after the state changed (cancelled, deleted, expired, banned).

## Checklist

- **Server-side truth:** prices, totals, discounts, plan, entitlements, roles, quotas, "is verified", "is paid" never accepted from the client; recomputed on the server; plan changes only via verified payment webhooks/receipts.
- **Payments and billing:** receipt/purchase-token validation done server-side with the store/provider; replay of a valid receipt on many accounts; refunds/chargebacks revoke entitlement; webhook signature + idempotency; currency/rounding; negative amounts; free-trial abuse by re-registering; subscription state drift between provider and DB.
- **Quotas and limits:** daily/monthly counters atomic and per verified identity; reset boundaries (timezone tricks), guest-account farming, device-ID resets, email aliasing (`a+1@gmail`), phone variants; limit applies before the cost is incurred (23).
- **Race conditions:** double-spend (two parallel redeems), TOCTOU on balance checks, duplicate creation. Use transactions, unique constraints, `UPDATE ... WHERE balance >= x`, idempotency keys.
- **Workflow bypass:** skipping verification/OTP/KYC-like steps (an app may have *removed* a step: check the server no longer trusts a flag that the removed step used to set, and that remaining steps cannot be skipped by calling later endpoints directly); skipping email/phone verification and still getting a verified status; approvals that the requester can approve.
- **Referral/promo abuse:** self-referral, code reuse, brute-forcing codes (entropy, rate limit), stacking.
- **Messaging and social features:** spam and harassment (rate limits, blocking, reporting), invitation links forwarding access, enumeration of users by phone/ID/email, impersonation (display names, verified badges), group-join without consent, deletion semantics (delete for me vs everyone, still in backups/exports), read receipts/presence privacy, message forwarding of private content, notification content.
- **Ownership transfer and deletion:** account deletion with active subscriptions, orphaned shared data, restoring deleted accounts (takeover via re-registering the same identifier), ID reuse (a new user inheriting a previous user's identifier and data).
- **Admin and support tooling:** impersonation features logged and limited; bulk operations capped; no "reset to default password"; support can't read content unnecessarily.
- **Feature flags and environments:** test/dev flags and magic values enabled in production (e.g. OTP "000000", `isTest` headers, debug query params).
- **Time and ordering:** expiry checks use server time; tokens/codes expire; scheduled jobs idempotent; clock skew handling; cancellation windows.
- **Numeric edge cases:** negative, zero, huge, fractional quantities; integer overflow; float money; unit mismatches; array lengths.
- **Data integrity:** foreign-key and uniqueness constraints in the DB, not only in the app; soft-delete leaks in queries; cascading deletes.
- **Scraping and automation:** bulk lookups of users/products; CAPTCHA/step-up where abuse costs money; honeypots; unusual-pattern alerts.
- **Third-party trust:** webhook/payment/AI provider responses validated (shape, signature, amounts).
- **Error and retry behaviour:** retries do not double-charge or double-send; partial failures leave consistent state; compensation logic.

## How to test (local instance, test data)

Write each abuse case as an integration test: parallel redeem (`Promise.all` of 10 calls), replayed receipt, skipped
step, tampered price field, expired code, other user's object, reused invite, deleted-then-used. These tests become the
regression suite and document the invariants.

## Fix and regression tests

Move rules into server-side domain functions with explicit state checks; DB constraints and transactions; idempotency
keys; per-identity counters; audit logging for money and admin actions. Each invariant gets one test that fails when
the guard is removed.
