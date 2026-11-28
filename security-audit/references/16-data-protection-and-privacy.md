# Data protection, privacy and logging

Maps to: OWASP A09 (Logging and Monitoring Failures), A02, MASVS-STORAGE/PRIVACY, GDPR/CCPA principles, app-store privacy rules. This is a **technical** review; it is not legal advice and never a compliance certification.

## 1. Data inventory (do this first)

For every data class (account identifiers, email, phone, name, location, contacts, messages, voice recordings,
photos, documents, IDs, payment, device IDs, advertising IDs, analytics events, AI prompts/outputs, logs, crash
reports) fill a row:

| Data | Collected where | Purpose | Stored where (DB, files, cache, logs, backups, 3rd party) | Encrypted at rest/in transit | Retention | Who can access | Sent to which third parties | Deletable by user? |

Follow each class across **app → API → database → file storage → backups → logs → third parties (AI provider, analytics, ads, crash, push, email/SMS, payment, CDN)**.

## 2. Checklist

- **Minimisation:** only what is needed; no collecting "just in case"; sensitive fields (IDs, precise location, biometrics, contacts) justified.
- **Storage protection:** at rest (see 15); least-privilege DB and file access; separate sensitive tables; no PII in file names or URLs; backups encrypted, access-controlled, tested restore, retention limit; old backups of deleted data expire.
- **Retention and deletion:** defined retention for each class; scheduled purge jobs exist and run; **account deletion really deletes** (rows, files, thumbnails, search index, caches, backups on expiry, third-party copies) or the limit is documented; soft-deleted data purged; uploads of deleted chats removed; temporary files cleaned.
- **Logs:** no passwords, tokens, OTPs, API keys, full request bodies, message text, transcripts, personal data, or AI prompts in application, proxy, error-tracking, CI or analytics logs. Check logging middleware, `console.log(req.body)`, error handlers that dump objects, reverse-proxy access logs with query strings (tokens in URLs!), WebSocket logging, crash reporters, APM payloads. Logs have access control and retention. Log injection (CR/LF) handled.
- **Audit trail:** security-relevant events (login, failed login, password/email change, role change, data export, deletion, admin actions, payment) are recorded with who/what/when/where, immutable enough, without sensitive content.
- **Error messages:** generic to clients; detail only in logs; no stack traces, SQL, file paths or internal hostnames.
- **Third-party flows:** what is sent to the AI/ML provider (prompts, audio, images, documents), analytics, ads, crash and push services; is the provider contract/setting "no training on your data"; region of processing; user told in the privacy policy; opt-out where required; minors' data and advertising (children's-data rules, ad personalisation consent, CMP/UMP for EU); SDK data collection matches the declared store labels.
- **Consent and transparency:** privacy policy exists and matches reality (and the app-store data-safety/privacy-nutrition forms); consent for optional processing (marketing, analytics, ads, voice storage); in-app deletion and export paths.
- **Cross-border and sector rules:** where data is hosted vs where users are; special categories (health, biometrics, children) trigger stricter handling. Flag for the owner/legal; do not conclude.
- **Client-side storage:** web `localStorage`/IndexedDB/cache; mobile app files, SQLite, `SharedPreferences`, `AsyncStorage`, keychain use, screenshots/app-switcher snapshots, clipboard, keyboard cache, backups (`allowBackup`), notification previews; desktop temp files and crash dumps.
- **Telemetry in production builds:** debug logging off, no verbose network logs, no test analytics.
- **Data exports and admin tools:** access-controlled, logged, no raw dumps emailed.
- **Anonymisation:** claims of "anonymous" data hold up (IDs linkable? small cohorts?).
- **Encryption claims:** chats "encrypted" vs "end-to-end encrypted" worded correctly everywhere (UI, store listing, docs).
- **Voice/photo/document specifics:** are recordings and images stored after processing? for how long? are EXIF/GPS stripped? are signed URLs or authenticated routes used to fetch them? does the AI provider retain them?

## 3. How to review

grep for logging calls near request/body/token variables, error-handling middleware, analytics `track(` payloads, SDK initialisers, retention/cron/purge code, delete endpoints and what they remove, storage paths, backup scripts, and data-processing disclosures in docs. Compare declared behaviour (privacy policy, docs, store forms) with code.

## 4. Fix and regression tests

Redact at the logger (denylist keys: `password`, `token`, `authorization`, `code`, `body`), delete or shorten retention,
implement deletion fully, move PII out of URLs, encrypt backups, document third-party flows. Tests: log-capture test
that a request with a password/OTP/token does not appear in logs; deletion test that every table/file for the user is
gone; retention job test with a clock fake; test that error responses contain no stack text.
