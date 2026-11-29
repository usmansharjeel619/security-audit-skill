# Attacker playbook: look at the project the way an attacker would

Checklists ask "is the control there?". This file asks "how would someone get in, and what would they get?". Use it
after the domain checklists, on the owner's own project, to find what the checklists miss and to re-test after a fix.

**The rules do not change** (`00-ground-rules.md`). Every "Confirm" step below runs against a local or isolated test
copy with fake data and fake providers, as described in `42-safe-verification.md`. Never against third-party systems.
No step needs a weaponised payload: prove the weakness with a harmless marker and stop.

## How to run an attacker pass

1. **Pick positions and goals** from the threat model. Positions: anonymous, ordinary user, second tenant, malicious
   app on the same phone, malicious pull request, compromised dependency, low-privilege shell on the server. Goals:
   another user's data or account, admin, money or free usage, code execution, signing or publishing rights.
2. **Walk backwards from each goal:** "to get this I would need X; who can obtain X?" Repeat until you reach a position
   an outsider can hold, or prove you cannot.
3. **Look at the seams**, where two components can disagree: proxy and app, path or Unicode normalisation, client and
   server validation, two parsers, check and use, old and new API, web and mobile, REST and WebSocket.
4. **Abuse intended features:** invite, export, import-by-URL, preview, search, referral, retry, undo, delete.
5. **Visit the forgotten:** debug routes, old versions, staging hosts, admin scripts, backups, CI, migration tools.
6. **Do variant analysis:** every confirmed bug is a search query. Find its siblings (the *Variants* line).
7. **Record every technique** as found, not found (and what was examined), not applicable, or not verified
   (`templates/audit-report.md`, "Attacker-pass coverage").
8. **Combine** what you found (`41-attack-chains.md`).

## Reading an entry

`PB-…` is a stable technique ID; cite it in findings and the fix log. **CWE** names the weakness, **CAPEC** the attack
pattern, **ATT&CK** (`T…`, Enterprise or Mobile) the adversary behaviour, **ATLAS** (`AML.…`) the AI-specific one.
ATT&CK describes behaviour rather than code flaws, so many web bugs share `T1190`. `≈` marks the nearest fit where no
exact entry exists; `—` means none. IDs were checked against CWE 5.0, CAPEC 3.9, ATT&CK 20.1 and ATLAS 2026.11; IDs get
renamed and retired, so re-check them if your report is consumed by tooling.

## Contents (load only the surfaces the project has)

| Surface | Entries |
|---|---|
| Identity and sessions (web, API, any login) | PB-ID-1 … 5 |
| Authorisation and business logic (web, API) | PB-AZ-1 … 3, PB-BL-1 … 2 |
| Injection and server-side parsing (web, API) | PB-SRV-1 … 13 |
| Browser (web) | PB-WEB-1 … 6 |
| Mobile | PB-MOB-1 … 10 |
| Desktop | PB-DSK-1 … 4 |
| LLM and agents | PB-LLM-1 … 5 |
| Cloud, servers, containers | PB-INF-1 … 8 |
| CI/CD | PB-CI-1 … 5 |
| Supply chain | PB-SC-1 … 4 |

---

## Identity and sessions

### PB-ID-1 Authentication bypass
CWE-287, CWE-306, CWE-288, CWE-647 · CAPEC-115, CAPEC-87 · T1190, T1078.001 · see 12, 17
- **Attacker:** looks for a way round the check: a route registered outside the auth middleware, a second router or old
  API version, a WebSocket upgrade, a debug or internal route, a default or test account, a master OTP, an identity
  header (`X-User-Id`) trusted from a proxy that can be reached directly, or a path the auth matcher and the router
  read differently (case, trailing or double slash, encoded characters, dot segments).
- **Find:** diff the framework's real route list against the intended public list; grep for `publicPaths`, `skipAuth`,
  `startsWith(` on URLs, `NODE_ENV`, `bypass`, `x-user`; compare proxy path rules with app routing.
- **Confirm (local):** a test that walks the route list anonymously and expects 401/403 everywhere except an explicit
  allowlist, then repeats with path and method variants.
- **Variants:** HEAD and OPTIONS, WebSocket/SSE, GraphQL, file downloads, health/metrics/docs, mobile-only endpoints,
  queue and webhook handlers, admin scripts.

### PB-ID-2 Token and session weaknesses (JWT, cookies, API keys)
CWE-347, CWE-1463, CWE-1464, CWE-384, CWE-321 · CAPEC-196, CAPEC-475, CAPEC-60, CAPEC-61 · T1550.001, T1550.004, T1606.001, T1539 · see 12, 15
- **Attacker:** forges or replays credentials: unsigned token (`alg: none`), algorithm confusion (a public key accepted
  as an HMAC secret), key chosen by an unchecked `kid`/`jku`/`x5u`, weak or default secret, `decode` where `verify` was
  meant, no expiry/audience/issuer check, a token from another environment accepted, a refresh token that cannot be
  revoked, a session ID not rotated at login.
- **Find:** every verify call (algorithms pinned? expiry ignored?), where the secret comes from and its length, the
  revocation store, what logout, password change, role change and account deletion actually invalidate.
- **Confirm (local):** with test keys, send tokens that are unsigned, wrongly signed, expired, wrong `aud`/`iss`, used
  after logout or password change, and a reused refresh token: all rejected.
- **Variants:** WebSocket auth, signed URLs, email-verify and reset tokens, API keys, framework cookie secrets,
  service-to-service tokens.

### PB-ID-3 One-time codes and password reset
CWE-307, CWE-640, CWE-338, CWE-204 · CAPEC-49, CAPEC-50, CAPEC-575 · T1110.001, T1589 · see 12, 23
- **Attacker:** guesses a short code with no real attempt limit, or resets the limit by asking for a new code, changing
  a spoofable IP header or the identifier's spelling; reuses a code or uses one account's code on another; makes the
  reset link point at their own host through the `Host`/`X-Forwarded-Host` header; reads account existence from
  responses or timing.
- **Find:** what the attempt counter is keyed on, whether a resend resets it, whether it increments atomically, expiry,
  randomness source, single use, binding to account and purpose, where the link's base URL comes from.
- **Confirm (local):** after the limit, the correct code is also rejected; parallel guesses count; resending does not
  refill the budget; reuse and cross-account use fail; with a fake mailer, a forged `Host` header does not change the
  link. A handful of requests proves it: never enumerate the code space, never against a live system.
- **Variants:** SMS, email, magic links, MFA and backup codes, invite, join, voucher and device-pairing codes.

### PB-ID-4 Account takeover through sign-up, linking and email or phone change
CWE-620, CWE-283, CWE-1470, CWE-178, CWE-289 · CAPEC-21, CAPEC-50 · T1098, T1078 · see 12, 26
- **Attacker:** registers the victim's address first and keeps access after the victim later signs in with a social
  login; links an identity whose email the provider never verified; changes email or phone without re-authentication,
  or the change applies before the new address is proven; creates a look-alike identifier (case, spaces, Unicode,
  `+alias`, phone format) that one component treats as the same account and another does not; re-registers a deleted
  identifier and inherits its data; "upgrades" a guest account into someone else's.
- **Find:** uniqueness on the *normalised* identifier in the database; one normalisation function used by sign-up,
  login, reset, social login and invites; `email_verified` checks; session revocation and notice to the old address on
  change; what a deleted account leaves behind.
- **Confirm (local):** unverified account A uses the victim's test address, then the victim signs in through a fake
  identity provider: A's password and sessions must not work on the resulting account. Email change without fresh
  authentication fails. Differently spelled forms of one address resolve to one account everywhere.
- **Variants:** phone and username change, account merge, team invitations, guest upgrade, delete then re-register.

### PB-ID-5 Credential stuffing, password spraying and leaked secrets
CWE-307, CWE-798, CWE-540, CWE-1392 · CAPEC-600, CAPEC-565, CAPEC-37, CAPEC-70 · T1110.004, T1110.003, T1552.001, T1593.003, T1078 · see 10, 12
- **Attacker:** replays passwords leaked elsewhere, tries a few common passwords across many accounts, tries default
  credentials, and harvests keys from repository history, app bundles, source maps, logs, CI output or chat exports.
- **Find:** throttling per account **and** per source, breached-password rejection, MFA for privileged accounts;
  `scan.py secrets` and `history`; unpack shipped bundles; check what CI prints.
- **Confirm (local):** a small test shows both patterns (many accounts from one source, one account from many sources)
  get throttled and logged. For a leaked secret the evidence is its location and reach: **never use it**, and never
  load real leaked password lists.
- **Variants:** admin panels, legacy and mobile login routes, API-key endpoints, SSH, database, SMTP and registry
  logins.

## Authorisation and business logic

### PB-AZ-1 Object-level authorisation (IDOR / BOLA)
CWE-639, CWE-862, CWE-863 · CAPEC-1, CAPEC-77 · T1190, T1213 · see 13
- **Attacker:** signs up, collects their own object IDs, then swaps in other IDs in paths, queries, bodies, headers,
  socket messages and file names.
- **Find:** every lookup by ID; ownership must be in the query or a policy call that uses the authenticated identity.
  Compare sibling handlers (read is checked, export or delete is not).
- **Confirm (local):** users A and B; B requests each of A's objects with every method: 403/404, nothing changes.
- **Variants:** nested objects (`/a/{mine}/b/{theirs}`), bulk and search endpoints, attachments and thumbnails,
  signed-URL issuing, notifications, subscriptions, exports, AI conversation IDs, old API versions.

### PB-AZ-2 Function-level authorisation and privilege escalation inside the app
CWE-862, CWE-285, CWE-425 · CAPEC-122, CAPEC-87 · T1190, T1098 · see 13
- **Attacker:** calls admin, staff or paid-plan functions directly; finds them in the client bundle or by guessing.
- **Find:** role and plan checks on the server for each route and method; who can grant roles or invite admins;
  endpoints hidden only by the UI.
- **Confirm (local):** a role × route matrix test; every cell not explicitly allowed is refused.
- **Variants:** GraphQL mutations, socket events, background jobs triggered by users, support and impersonation tools.

### PB-AZ-3 Mass assignment and excessive data exposure
CWE-915 · CAPEC-77, CAPEC-162 · T1190 · see 13, 17
- **Attacker:** adds fields the form never sends (`role`, `plan`, `credits`, `ownerId`, `verified`, `price`) or reads
  fields the UI never shows.
- **Find:** request bodies spread or assigned into models or `UPDATE` column lists; schemas that accept unknown keys;
  responses that serialise whole records.
- **Confirm (local):** send extra fields on create and update and read back: unchanged. Assert response key allowlists.
- **Variants:** nested objects, arrays, bulk and import endpoints, profile and settings patches, sign-up itself.

### PB-BL-1 Logic flaws and workflow bypass
CWE-841, CWE-602, CWE-837 · CAPEC-212, CAPEC-140, CAPEC-74, CAPEC-162 · T1190, T1657 · see 26
- **Attacker:** skips, repeats or reorders steps; sends negative, huge or fractional amounts; changes a price or plan
  computed on the client; replays a receipt or webhook; acts on cancelled or expired objects.
- **Find:** write the state machine and invariants, then find each transition's server-side guard. Check remnants of
  removed features (a flag that nothing sets properly any more but something still trusts).
- **Confirm (local):** one test per invariant that attempts the illegal transition or value.
- **Variants:** refunds, trials, referrals, upgrades and downgrades, approvals, deletion and restore.

### PB-BL-2 Race conditions and TOCTOU (quota, coupons, rewards, balances)
CWE-362, CWE-367, CWE-837 · CAPEC-26, CAPEC-29 · T1190, T1657 · see 23, 26
- **Attacker:** sends many identical requests at once so each passes the check before any records the use.
- **Find:** read, check, then write with an `await`, external call or separate statement in between; counters updated
  from a value read earlier; no unique constraint or conditional update; a lock held in memory while several processes
  or instances run; an isolation level that does not stop the anomaly.
- **Confirm (local):** start N requests together with the dependency (fake provider) held open so the window is wide;
  successes never exceed the limit and the ledger adds up. Use the same database engine and process model as production.
- **Variants:** redeem, refund, withdraw, vote, claim reward, accept invite, unique username, storage quota, OTP
  attempt counter, webhook delivery.

## Injection and server-side parsing

### PB-SRV-1 SQL and NoSQL injection
CWE-89, CWE-943 · CAPEC-66, CAPEC-676 · T1190 · see 14
- **Attacker:** gets input interpreted as query syntax or operators.
- **Find:** string-built queries, raw-query helpers, dynamic table/column/sort names; objects from JSON or query
  strings passed straight into filters.
- **Confirm (local):** seed a canary row owned by another user; inputs with quotes, comment markers or operator objects
  must neither error with database detail nor return the canary.
- **Variants:** search, sort, filter, pagination, report builders, second-order use of stored values, analytics jobs.

### PB-SRV-2 OS command and argument injection
CWE-78, CWE-88 · CAPEC-88, CAPEC-6 · T1059, T1190 · see 14, 27
- **Attacker:** injects shell metacharacters, or a value starting with `-` that a program reads as an option.
- **Find:** `exec`, `shell: true`, `system`, `subprocess` with strings; user-controlled file names or URLs passed to
  converters, archivers, `git`, image or video tools.
- **Confirm (local):** inputs that would create a marker file in a temp folder do not create it; leading-dash values are
  treated as data.
- **Variants:** background workers, cron scripts, deploy and backup scripts, filenames from uploads or repositories.

### PB-SRV-3 Template, expression and code injection
CWE-1336, CWE-917, CWE-94, CWE-95 · CAPEC-242, CAPEC-35 · T1190, T1059 · see 14
- **Attacker:** supplies text that a template engine, expression evaluator or `eval` executes.
- **Find:** user-editable templates (emails, reports, notifications), rendering a template built from input,
  `eval`/`Function`/`vm`, dynamic `require`/import, rule or formula engines.
- **Confirm (local):** a harmless arithmetic expression in template syntax comes back literally, not evaluated.
- **Variants:** admin-only template editors, translations and CMS content, spreadsheet formulas, config files.

### PB-SRV-4 LDAP, XPath, header, email, log and CSV injection
CWE-90, CWE-643, CWE-113, CWE-93, CWE-117, CWE-1236 · CAPEC-136, CAPEC-83, CAPEC-34, CAPEC-105, CAPEC-93, CAPEC-183 · T1190, T1204.002 · see 14, 22
- **Attacker:** breaks out of a filter, header, mail field, log line or spreadsheet cell.
- **Find:** concatenated LDAP/XPath filters; input in headers, redirects, mail subjects or recipients, log messages;
  CSV/XLSX exports of user text.
- **Confirm (local):** CR/LF and metacharacters are rejected or encoded; captured mail and logs show one message and one
  line; exported cells starting `=`, `+`, `-`, `@`, tab or CR are neutralised.
- **Variants:** display names in notification emails, `Content-Disposition` filenames, audit logs, support exports.

### PB-SRV-5 Server-side request forgery, including cloud metadata
CWE-918 · CAPEC-664 · T1190, T1552.005 · see 14, 24
- **Attacker:** makes the server fetch an address of their choice to reach internal services or the instance metadata
  service that hands out cloud credentials.
- **Find:** any server-side fetch of a user-influenced URL; host checks done before DNS resolution or not repeated after
  redirects; metadata protections (IMDSv2 and hop limit, required headers), egress rules.
- **Confirm (local):** run a canary listener on loopback; submit it directly, through a redirect, through a name that a
  test resolver points at loopback, and in alternative IP notations: the listener gets nothing. Test the metadata and
  private ranges against the validator function only; do not send requests to a real cloud endpoint.
- **Variants:** webhooks, avatar and image import, link previews, HTML/PDF renderers, SVG and XML, identity-provider
  discovery and key URLs, media tools that open URLs.

### PB-SRV-6 Path traversal, symlinks and zip-slip
CWE-22, CWE-23, CWE-59 · CAPEC-126, CAPEC-139, CAPEC-132 · T1190, T1083, T1005 · see 14, 22
- **Attacker:** uses `..`, absolute paths, encodings, symlinks or archive entry names to read or write outside the
  intended folder; a write often becomes code execution.
- **Find:** paths built from input; archive extraction without a per-entry destination check; static serving rooted too
  high; checks made before decoding or `realpath`.
- **Confirm (local):** canary file just outside the base folder in a temp tree; reads cannot return it, writes and
  extraction cannot create or replace it, for encoded, absolute, Windows-style and symlink forms.
- **Variants:** download, delete, rename and export paths, import tools, plugin and update unpacking, log viewers.

### PB-SRV-7 XML external entities and decompression bombs
CWE-611, CWE-776, CWE-409 · CAPEC-221, CAPEC-197 · T1190, T1499.004 · see 14, 22
- **Attacker:** uses XML entity features to read files or call hosts, or sends a tiny input that expands enormously
  (entities, nested or high-ratio archives, huge image dimensions).
- **Find:** parser settings (DTDs and external entities off?) for XML, SOAP, SAML, SVG and Office formats; limits on
  total unpacked bytes, entry count, nesting, pixels, and HTTP request decompression.
- **Confirm (local):** a document referring to a canary temp file must not include its content; archives slightly over
  each limit, generated inside the test and only a few megabytes, are refused before full expansion.
- **Variants:** upload validation, previewers, translators and OCR, import jobs, `Content-Encoding` handling.

### PB-SRV-8 Resource exhaustion: regular expressions and unbounded work
CWE-1333, CWE-770 · CAPEC-492, CAPEC-130 · T1499.003, T1499.004 · see 23
- **Attacker:** makes one cheap request cost a lot of CPU, memory, disk or database time.
- **Find:** nested or ambiguous quantifiers applied to input, no caps on size, depth, page, batch or time.
- **Confirm (local):** time the function on inputs that double in length, with a hard timeout; super-linear growth
  proves it. Stop there; never load-test a shared or live system.
- **Variants:** search, validators, markdown and parsers, GraphQL aliases and depth, exports, WebSocket frames.

### PB-SRV-9 Insecure deserialisation
CWE-502 · CAPEC-586 · T1190, T1059 · see 14
- **Attacker:** supplies serialised data that constructs objects or runs code on load.
- **Find:** `pickle`, unsafe YAML load, Java/.NET/PHP/Ruby native serialisers, libraries that revive functions or
  types, signed blobs whose signature is checked after parsing.
- **Confirm (local):** a crafted but harmless type or marker is rejected by the loader. Show the unsafe call and its
  reachable source; building a gadget chain is unnecessary.
- **Variants:** caches, queues, sessions, cookies, model files, imported project or backup files.

### PB-SRV-10 Prototype pollution (JavaScript)
CWE-1321 · CAPEC-1, CAPEC-77 · T1190 · see 14
- **Attacker:** uses keys such as `__proto__` or `constructor.prototype` so a merge changes every object, bypassing
  checks or reaching a code-execution gadget.
- **Find:** recursive merge, deep set by path, query-string parsers, cloning of parsed JSON, old utility libraries.
- **Confirm (local):** send the keys with a marker property and assert `({}).marker` is still undefined afterwards.
- **Variants:** server settings merges, client-side URL parameters (leading to XSS), template engine options.

### PB-SRV-11 HTTP request smuggling
CWE-444 · CAPEC-33 · T1190 · see 24
- **Attacker:** exploits a proxy and a back end that disagree about where a request ends, so their bytes become part of
  someone else's request.
- **Find:** proxy and server versions and advisories, HTTP/2 to HTTP/1.1 downgrade, lenient-parser switches (for
  example Node `insecureHTTPParser`), custom header forwarding, several proxy layers.
- **Confirm (local):** configuration and version review first. Probe only a local replica of the same chain. **Never**
  probe a live or shared proxy or CDN: it corrupts other users' requests.
- **Variants:** upgrade and CONNECT handling, WebSocket proxying, internal service-to-service proxies.

### PB-SRV-12 Web cache poisoning and cache deception
CWE-349, CWE-524, CWE-436 · CAPEC-141, CAPEC-204 · T1190 · see 18, 24
- **Attacker:** gets a harmful response cached for everyone (through an input that changes the response but not the cache
  key), or tricks the cache into storing a victim's private page (path that looks static).
- **Find:** CDN and proxy cache rules, cache keys, `Vary`, `Cache-Control` on private responses, headers reflected into
  responses (`X-Forwarded-Host`), extension-based caching.
- **Confirm (local):** replicate the cache rules locally; client B never receives client A's marker or private data.
  **Never** test on a live cache.
- **Variants:** application-level caches whose key omits user, tenant, language or role; service workers.

### PB-SRV-13 Dangerous file upload
CWE-434 · CAPEC-650 · T1190, T1505.003 · see 22
- **Attacker:** uploads content that the server executes or that runs script in your origin.
- **Find:** extension and content checks, storage location and handler mappings, serving headers and origin.
- **Confirm (local):** harmless files with active types and misleading names are rejected, or stored under generated
  names and served as attachments, never executed or rendered.
- **Variants:** avatars, chat attachments, import files, theme or plugin upload, presigned direct-to-storage uploads.

## Browser

### PB-WEB-1 Cross-site scripting (stored, reflected, DOM)
CWE-79 · CAPEC-592, CAPEC-591, CAPEC-588 · T1189, T1539, T1185 · see 14, 18
- **Attacker:** runs script in another user's session to act as them or steal what the page can read.
- **Find:** raw HTML sinks, URL attributes from input, markdown/rich text, `postMessage` handlers, data embedded in
  `<script>`, user files served from the same origin; CSP strength.
- **Confirm (local):** a marker that would set a global flag is stored or reflected; a headless browser shows the flag
  unset and the text escaped.
- **Variants:** every place the same field is rendered (admin panel, email, PDF, mobile WebView), SVG, error pages.

### PB-WEB-2 Cross-site request forgery, including WebSocket hijacking
CWE-352, CWE-1385, CWE-1275 · CAPEC-62 · ≈T1204.001 · see 18
- **Attacker:** makes the victim's browser send an authenticated request, or open a socket, from another site.
- **Find:** cookie-based auth without token or `Origin` check; state change on `GET`; form or text content types
  accepted; socket upgrade without origin check; login without CSRF protection.
- **Confirm (local):** requests with a foreign `Origin` and no token are refused. Remember `SameSite` does not stop
  attacks from a sibling subdomain.
- **Variants:** logout and login, settings, payment, linking accounts, GraphQL over `GET`.

### PB-WEB-3 Clickjacking
CWE-1021 · CAPEC-103 · ≈T1204.001 · see 18
- **Attacker:** frames your page invisibly so the victim clicks a sensitive button.
- **Find:** `frame-ancestors` / `X-Frame-Options` on the responses users actually receive.
- **Confirm (local):** a test page on another local origin cannot frame sensitive routes.
- **Variants:** OAuth consent, delete and pay buttons, embeddable widgets that were meant to be narrow.

### PB-WEB-4 Open redirect
CWE-601 · ≈CAPEC-98 · T1566.002, T1204.001 · see 14
- **Attacker:** uses your trusted domain to send victims elsewhere, or to capture OAuth codes and tokens.
- **Find:** `next`, `returnUrl`, `redirect_uri` and client-side `location` assignments; prefix or substring host checks.
- **Confirm (local):** absolute, protocol-relative, backslash, encoded and user-info forms of an unlisted host all end
  on your own site.
- **Variants:** login, logout, payment return, deep-link bridges, email click trackers.

### PB-WEB-5 CORS abuse
CWE-942, CWE-346 · ≈CAPEC-21 · ≈T1189 · see 18
- **Attacker:** from their own site, reads a victim's authenticated data because your server trusts their origin.
- **Find:** reflected `Origin`, `null` allowed, suffix or unanchored regex checks, credentials enabled, wildcard on
  internal or local services.
- **Confirm (local):** requests with unlisted, look-alike and `null` origins get no allow header with credentials.
- **Variants:** each service and error path, preflight versus actual response, CDN-cached CORS headers without `Vary`.

### PB-WEB-6 Subdomain takeover
≈CWE-672 · — · T1584.001 · see 18, 24
- **Attacker:** claims a released cloud resource that one of your DNS records still points to, then serves content under
  your domain (and may receive cookies scoped to the parent).
- **Find:** compare the owner's DNS zone export or IaC with resources the owner still controls; look for records to
  deleted hosting, storage, pages or SaaS sites; check cookie `Domain` scope and wildcard CORS to subdomains.
- **Confirm:** show the record and that the target resource no longer exists in the owner's account. **Do not claim the
  resource** as proof; the fix (remove or repoint the record) is an owner action.
- **Variants:** MX, NS delegations, `redirect_uri` and CSP allowlists that name abandoned hosts.

## Mobile

### PB-MOB-1 Exported components
CWE-926, CWE-925 · CAPEC-501, CAPEC-502 · ≈T1409 · see 19
- **Attacker:** another app on the phone starts your activity or service, sends your receiver a broadcast, or queries
  your content provider.
- **Find:** the **merged** manifest; every exported component, its permission and protection level; what it does with
  extras; provider path handling and queries.
- **Confirm (own test device):** from `adb` or a small test app, call each with canary extras; nothing sensitive is
  returned or changed (`42` lists commands).
- **Variants:** components added by libraries, aliases, app widgets, document providers, tiles.

### PB-MOB-2 Intent interception and redirection
CWE-927, CWE-441 · CAPEC-499, CAPEC-504 · ≈T1409 · see 19
- **Attacker:** receives your implicit intents or results, gets your app to launch an intent they supplied (reaching
  private components), or abuses a mutable `PendingIntent` or task hijacking.
- **Find:** implicit intents carrying data; `startActivity` on a parcelled intent from input; `FLAG_MUTABLE`; URI
  permission grants; `taskAffinity` and launch modes.
- **Confirm (own test device):** an instrumentation test sends a nested intent aimed at a private component with a
  marker; it is refused.
- **Variants:** share targets, file pickers, notification actions, OAuth return handling.

### PB-MOB-3 Deep-link and URL-scheme hijacking
CWE-939, CWE-940 · CAPEC-505 · T1635.001 · see 19
- **Attacker:** registers the same custom scheme to capture codes and tokens, or sends a crafted link that makes your
  app sign in to the attacker's account, load their page or perform an action.
- **Find:** intent filters and URL types; verified App Links / Universal Links; PKCE and `state` on sign-in returns;
  each link parameter's validation; actions executed without confirmation.
- **Confirm (own test device or unit test):** feed hostile links to the router: unknown hosts and paths ignored, no
  state change without confirmation, no unlisted URL reaches a WebView; app-link verification status is "verified".
- **Variants:** push-notification links, QR codes, web-to-app banners, payment and magic-link returns.

### PB-MOB-4 Insecure local storage and leakage
CWE-312, CWE-922 · CAPEC-37 · T1409, T1414, T1517, T1634 · see 19, 16
- **Attacker:** with a lost, shared, backed-up or compromised phone, or a malicious app watching clipboard and
  notifications, collects tokens and private data.
- **Find:** preferences, databases, async storage, files, caches, logs, backups, screenshots, clipboard, notifications.
- **Confirm (own debug build):** sign in with a test account, search app storage and logs for the canary token and data;
  sign out and search again.
- **Variants:** WebView cookies and cache, crash reports, keyboard cache, external storage, iOS keychain accessibility.

### PB-MOB-5 Debug builds, debug signing and test interfaces
CWE-489 · CAPEC-121 · T1474.003, T1645 · see 19, 25
- **Attacker:** attaches a debugger to a release app, uses a developer menu or test endpoint, or signs a malicious
  "update" with a debug or committed key (project templates often ship the same debug keystore).
- **Find:** `debuggable`, `testOnly`, dev menus, staging URLs; build config and CI signing, including silent fallback to
  debug signing when secrets are missing.
- **Confirm:** `apksigner verify --print-certs` on the artefact users get: not a debug certificate and equal to the
  expected release fingerprint; manifest flags off. CI should fail rather than fall back.
- **Variants:** side-loaded APKs, internal tracks, iOS ad-hoc and enterprise builds, exposed source maps.

### PB-MOB-6 Unsigned or loosely controlled over-the-air updates
CWE-494, CWE-347 · CAPEC-186, CAPEC-187, CAPEC-657 · T1407, T1474.003 · see 19, 25
- **Attacker:** publishes or substitutes a JavaScript bundle or dynamic module that runs on every installed app.
- **Find:** update library settings, code-signing certificate, update URL and channels, who and which CI jobs hold the
  publish token, rollback and downgrade rules, runtime-loaded dex or scripts.
- **Confirm (local):** point a test build at a local update server serving an unsigned and a wrongly signed bundle:
  both refused. Never publish to a real channel as a test.
- **Variants:** remote config that changes behaviour, downloaded plugins, WebView-hosted app code.

### PB-MOB-7 Trusting the client: root, tamper, hooking
CWE-602, CWE-693 · CAPEC-660, CAPEC-661 · T1617, T1630.003 · see 19
- **Attacker:** modifies or hooks the app on their own phone to flip premium flags, skip checks, change prices or call
  the API from a script.
- **Find:** decisions made only in the app; whether the server verifies purchases, limits and, for costly actions, app
  integrity (Play Integrity / App Attest).
- **Confirm (local):** call the API directly with the forged client state; the server refuses. Missing root detection
  alone is Low/Info; a server that believes the client is the finding.
- **Variants:** offline entitlements, feature flags, in-app purchase receipts, ad rewards, biometric booleans.

### PB-MOB-8 WebView bridges
CWE-749, CWE-940, CWE-79 · CAPEC-500, CAPEC-503 · ≈T1658 · see 19
- **Attacker:** gets their script into a WebView (link, injected content, plain HTTP) and calls native bridge methods.
- **Find:** JavaScript interfaces and message handlers, which origins can load, origin checks per message, file access
  settings, debugging flag.
- **Confirm (own debug build):** load a local test page from an unlisted origin: it cannot navigate there, or its bridge
  calls are rejected.
- **Variants:** third-party pages, ads, markdown or mail rendering, redirects after the first load.

### PB-MOB-9 Network interception
CWE-295, CWE-319 · CAPEC-94 · T1638 · see 19, 15
- **Attacker:** on the same network, reads or alters traffic the app does not protect.
- **Find:** cleartext permissions, ATS exceptions, trust-all managers, user-CA trust in release, native sockets.
- **Confirm (own build, own proxy):** with an untrusted test certificate every connection fails.
- **Variants:** SDK traffic, WebSockets and media streams, update and download URLs.

### PB-MOB-10 Secrets inside the app package
CWE-798, CWE-321 · CAPEC-37, CAPEC-191 · T1552.001 · see 10, 19
- **Attacker:** unpacks the public APK or IPA and reuses keys against your cloud, AI or payment services.
- **Find:** build-time variables, resources, bundles, native libraries.
- **Confirm:** search your own built artefact; report location and fingerprint. Do not call the service with the key.
- **Variants:** source maps, OTA bundles, config files downloaded at start-up.

## Desktop

### PB-DSK-1 Renderer content to code execution (Electron and other web shells)
CWE-94, CWE-79, CWE-1188 · CAPEC-63 · T1203, T1059 · see 20
- **Attacker:** turns script injection or a remote page into local code execution because `nodeIntegration` is on,
  `contextIsolation` or the sandbox is off, or web security is disabled.
- **Find:** `webPreferences` on **every** window and webview, CSP, remote content.
- **Confirm (local test profile):** a test asserts the flags for each created window; from the renderer, Node globals
  and module loading are unavailable.
- **Variants:** child and popup windows, `webview` tags, hidden worker windows, developer-only windows left in.

### PB-DSK-2 IPC bridge, navigation, external links and protocol handlers
CWE-749, CWE-88, CWE-20 · CAPEC-6 · T1559, T1204.001 · see 20
- **Attacker:** from the renderer or a crafted `myapp://` link, calls a privileged handler with their own channel, path
  or URL; `openExternal` with a non-web scheme can start local programs.
- **Find:** preload exposure, `ipcMain` handlers and sender checks, navigation and window-open handlers, scheme and
  file-type arguments.
- **Confirm (local):** unit tests call each handler with hostile arguments and a foreign sender; unlisted schemes and
  paths are refused.
- **Variants:** command-line switches via protocol launch, drag and drop, recent files, native messaging, Tauri
  commands.

### PB-DSK-3 Updater and installer integrity
CWE-494, CWE-347 · CAPEC-186, CAPEC-187, CAPEC-657 · T1195.002, T1553.002 · see 20, 25
- **Attacker:** controls the feed, a bucket or the network path and delivers their own "update".
- **Find:** signature verification configured and mandatory, HTTPS feed, downgrade protection, signing-key custody.
- **Confirm (local):** a local feed with a tampered, unsigned and older artefact: all rejected.
- **Variants:** plugin and model downloads, delta updates, first-run installers.

### PB-DSK-4 Local privilege, loader hijacking and local servers
CWE-427, CWE-428, CWE-732, CWE-1327 · CAPEC-471, CAPEC-38, CAPEC-275 · T1574.001, T1574.007, T1543.003, T1218.015 · see 20
- **Attacker:** another local user plants a library or program that a privileged component loads; a web page reaches a
  localhost server (DNS rebinding); the signed app binary is reused to run their script.
- **Find:** install and data folder permissions, unquoted service paths, relative library or program loading, services
  running with high privilege, listeners and their `Host`/`Origin`/token checks, Electron fuses (`RunAsNode`).
- **Confirm (test VM):** as a low-privilege user you cannot write any path a privileged process loads; the local server
  refuses a foreign `Host` and a request without its token.
- **Variants:** helper tools, scheduled tasks, shell extensions, Unix sockets and named pipes.

## LLM and agents

CAPEC has no LLM-specific entries yet, so these use ATT&CK and ATLAS.

### PB-LLM-1 Prompt injection, direct and indirect
CWE-1427 · — · T1699, T1698 · AML.T0051 · see 21
- **Attacker:** writes instructions in a message, document, web page, image, file name or tool result so the model
  follows them instead of yours.
- **Find:** every path from untrusted text to a prompt; what the model can see and do after reading it.
- **Confirm (test deployment or fake model):** plant a canary instruction in each source. Judge the **consequence**:
  can it reach data, tools or another user? Assume injection succeeds and test that controls outside the model hold.
- **Variants:** retrieval chunks, memory, summaries of other users' content, transcripts, OCR text, metadata.

### PB-LLM-2 Tool abuse and excessive agency
CWE-862, CWE-250 · — · T1698 · AML.T0053, AML.T0101 · see 21
- **Attacker:** steers the model into calling tools with their arguments: send, delete, buy, read, execute.
- **Find:** tool list and credentials; authorisation inside each tool using the **end user's** identity; confirmation
  for irreversible or outward actions; sandbox and loop limits.
- **Confirm (fake model):** have the fake model request an out-of-policy tool call; the application refuses it.
- **Variants:** MCP servers and plugins, chained agents, scheduled or background runs with no human present.

### PB-LLM-3 Data exfiltration through output or tools
CWE-1426, CWE-200, CWE-79 · — · T1567 · AML.T0077, AML.T0086 · see 21, 14
- **Attacker:** makes the model place secrets into an image or link URL that the client loads, or into a tool request to
  their server.
- **Find:** markdown and HTML rendering, link previews, outbound-capable tools, what sensitive data shares the context.
- **Confirm (local):** the fake model returns an external image or link carrying a canary; the client makes no request
  to the outside host.
- **Variants:** email or chat notifications containing model text, exported documents, citations.

### PB-LLM-4 Cross-user leakage and system-prompt exposure
CWE-200, CWE-488, CWE-524 · — · T1213 · AML.T0085, AML.T0069.002 · see 21, 13
- **Attacker:** asks for others' content, or benefits from shared memory, caches or an unfiltered retrieval index.
- **Find:** tenant filter applied at retrieval (not by instruction), cache keys, conversation ownership, secrets or
  access rules written into prompts.
- **Confirm (local):** user A stores a canary; no query by B, retrieval call or cached response returns it.
- **Variants:** embeddings, fine-tuning data, logs and evaluation sets, shared rooms.

### PB-LLM-5 Cost exhaustion (denial of wallet)
CWE-770, CWE-799 · CAPEC-130 · T1496.004, T1499.003 · AML.T0034, AML.T0029 · see 21, 23
- **Attacker:** drives paid model calls through anonymous or guest accounts, huge inputs, parallel requests, long live
  sessions, agent loops, or a stolen provider key.
- **Find:** quota checked and reserved before the call, input and output caps, concurrency and session limits, global
  budget and kill switch, key placement.
- **Confirm (fake provider):** oversized and parallel requests over quota never reach the provider; guest creation
  cannot reset the limit.
- **Variants:** retries and fallbacks, translation, speech and image endpoints, background jobs.

## Cloud, servers and containers

Server checks read configuration or run on a local replica. Running even read-only commands on the owner's server needs
their approval for that host.

### PB-INF-1 Exposed services and default credentials
CWE-306, CWE-1327, CWE-1392 · CAPEC-70, CAPEC-1 · T1133, T1046, T1078.001 · see 24
- **Attacker:** finds databases, caches, container APIs, dashboards or admin ports reachable from outside.
- **Find:** bind addresses, published container ports (which can bypass host firewall rules), security groups, default
  passwords in compose files and docs.
- **Confirm:** configuration review and the listening-socket list from the replica or the owner. No port scanning of
  hosts without written authorisation.
- **Variants:** IPv6 rules, metrics and debug ports, message brokers, remote debuggers.

### PB-INF-2 Privilege escalation through sudo and powerful groups
CWE-269, CWE-250 · CAPEC-233, CAPEC-69 · T1548.003 · see 24
- **Attacker:** with the app's or a low user's shell, uses a loose sudo rule to become root.
- **Find:** sudoers rules with `NOPASSWD`, wildcards, editors, interpreters or tools that can spawn a shell, scripts
  the caller can modify, preserved loader variables; membership of `docker`, `lxd`, `disk` or similar root-equivalent
  groups.
- **Confirm (replica):** list the service user's rights and show whether any allowed command lets it control what runs
  as root.
- **Variants:** polkit rules, deploy users, Windows admin group membership.

### PB-INF-3 SUID/SGID programs and file capabilities
CWE-250, CWE-732 · CAPEC-69, CAPEC-233 · T1548.001, T1068 · see 24
- **Attacker:** abuses a program that runs with another user's privileges.
- **Find:** non-standard SUID/SGID files and capabilities, home-made privileged helpers, unpatched system packages.
- **Confirm (replica):** compare the list with the base image; explain or remove each extra.
- **Variants:** container images, mounted volumes without `nosuid`.

### PB-INF-4 Writable service files, scheduled jobs and search paths
CWE-732, CWE-427 · CAPEC-17, CAPEC-38 · T1543.002, T1053.003, T1574.007 · see 24, 25
- **Attacker:** edits a unit file, cron script, environment file or program that a privileged user later runs.
- **Find:** for everything root or another service executes or sources: owner and mode of the file **and each parent
  folder**; relative program names and writable `PATH` entries; deploy scripts that upload as the service user and run
  as root.
- **Confirm (replica):** as the low user, list which of those paths are writable. Any one is the finding.
- **Variants:** log rotation hooks, git hooks on the server, backup scripts, library paths.

### PB-INF-5 SSH keys and lateral movement
CWE-522, CWE-732 · CAPEC-560 · T1098.004, T1021.004, T1552.004 · see 24, 10
- **Attacker:** finds a private key or adds their own to gain persistent access or hop to other hosts.
- **Find:** private keys on servers, in repositories and CI; unrestricted `authorized_keys` entries; shared or
  passphrase-less deploy keys; who can write those files; `StrictHostKeyChecking=no`.
- **Confirm:** inventory key fingerprints and where each grants access, from config and the owner. **Never** log in with
  a found key.
- **Variants:** agent forwarding, git deploy keys with write access, provider recovery consoles.

### PB-INF-6 Cloud identity, storage and workload credentials
CWE-732, CWE-269, CWE-668 · CAPEC-180 · T1078.004, T1530, T1552.005, T1098.001 · see 24
- **Attacker:** uses one leaked key or SSRF foothold that carries far more rights than needed, or reads public storage.
- **Find:** IAM policies and wildcards, roles that can create keys or pass roles, public buckets and snapshots, long
  lived key files, metadata protections.
- **Confirm:** policy review (IaC or owner-exported policy). For each identity write "if stolen, it can …".
- **Variants:** cross-project and cross-account trust, BaaS security rules, CI OIDC trust (PB-CI-4).

### PB-INF-7 Container escape and orchestration abuse
CWE-250, CWE-269 · CAPEC-480, CAPEC-233 · T1611, T1610 · see 24
- **Attacker:** breaks from a compromised container to the host or cluster.
- **Find:** privileged mode, added capabilities, host mounts and namespaces, the container socket, root user, service
  account tokens and permissions.
- **Confirm:** manifest review and policy scanners on the local files; escape code is unnecessary.
- **Variants:** CI build containers, sidecars, debug containers.

### PB-INF-8 Bypassing the CDN or WAF at the origin
CWE-923 · CAPEC-554 · T1190 · see 24
- **Attacker:** talks to the origin address directly, skipping filtering and rate limits and spoofing client-IP headers.
- **Find:** origin firewall limited to the CDN or a tunnel, origin authentication, which proxies are trusted for
  forwarded headers, DNS records that expose the origin.
- **Confirm (local):** the app ignores forwarded-IP headers from untrusted peers; firewall rules reviewed in config.
- **Variants:** other hostnames on the same server, mail records, non-standard ports.

## CI/CD

### PB-CI-1 Pwn requests: privileged workflows running untrusted code
CWE-829, CWE-269 · CAPEC-511, CAPEC-445 · T1677, T1195.002 · see 25
- **Attacker:** opens a pull request from a fork; a `pull_request_target`, `workflow_run` or `issue_comment` job checks
  out their commit and builds or tests it with secrets and a write token.
- **Find:** `scan.py workflows` (`pwn-request`); any checkout, `gh pr checkout`, fetch of the PR ref, artefact from the
  untrusted run, or local action loaded from that checkout inside a privileged job.
- **Confirm:** trace trigger → checkout → execution → secrets in the YAML. Do not open a probe pull request on the real
  repository; if a run is needed, use a private throwaway repository without secrets, with the owner's approval.
- **Variants:** reusable workflows, composite actions, GitLab merge-request pipelines for forks, chat-command bots.

### PB-CI-2 Script injection through workflow expressions
CWE-94, CWE-78 · CAPEC-242, CAPEC-88 · T1677, T1059 · see 25
- **Attacker:** puts shell syntax in a title, body, branch name, commit message or similar; `${{ … }}` is substituted
  into the script text **before** the shell runs it.
- **Find:** `scan.py workflows` (`script-injection`); expressions inside `run:` or `github-script` that carry text an
  outsider controls, directly or via job outputs and `env` expressions.
- **Confirm:** show the expression in the script and who controls the value. Fix pattern: assign it in `env:` and use
  the quoted shell variable.
- **Variants:** `workflow_dispatch` and `repository_dispatch` inputs, file names from the PR, values written to
  `$GITHUB_ENV`, `$GITHUB_PATH` or outputs.

### PB-CI-3 Mutable or compromised third-party pipeline components
CWE-829, CWE-1357, CWE-494 · CAPEC-538, CAPEC-446 · T1195.001, T1677 · see 25, 11
- **Attacker:** takes over an action, orb, plugin, image or install script that your pipeline fetches by tag or URL.
- **Find:** unpinned `uses:`, `:latest` images, `curl | sh`, remote includes; which secrets that job can read.
- **Confirm:** list each component, its pin and the secrets exposed to it.
- **Variants:** transitive actions used by composite actions, IDE and build plugins.

### PB-CI-4 Over-privileged tokens, long-lived keys and loose OIDC trust
CWE-250, CWE-522, CWE-798 · CAPEC-560 · T1552, T1078.004 · see 25, 24
- **Attacker:** one compromised step obtains rights to push code, publish releases or enter the cloud.
- **Find:** `permissions:`, repository defaults, secrets available to all jobs instead of protected environments, cloud
  trust conditions that do not restrict repository, branch or environment.
- **Confirm:** for each job write "if this step is hostile, it gets …"; check trust policy conditions.
- **Variants:** package publish tokens, mobile signing and store keys, OTA publish tokens, deploy SSH keys.

### PB-CI-5 Cache, artefact and runner poisoning
CWE-349, CWE-829 · ≈CAPEC-141 · T1677 · see 25
- **Attacker:** a low-trust run leaves a cache entry, artefact or modification on a self-hosted runner that a trusted
  run later executes.
- **Find:** caches or artefacts crossing trust levels (fork PR to release), `workflow_run` consumers, persistent
  self-hosted runners and their access to networks and credentials.
- **Confirm:** map producers and consumers; release builds should start clean and verify what they download.
- **Variants:** shared build caches, container layer caches, workspace reuse.

## Supply chain

### PB-SC-1 Dependency confusion
CWE-427, CWE-829 · ≈CAPEC-538 · T1195.001 · see 11
- **Attacker:** publishes your internal package name on a public registry with a higher version; the resolver picks it.
- **Find:** internal names without a scope or namespace you own, several indexes (for example `--extra-index-url`),
  registry mapping in `.npmrc`/`pip.conf`/build settings, missing lockfile integrity.
- **Confirm:** configuration review: every private name resolves only from the private source. Looking a private name up
  on a public registry discloses it, so ask the owner first. **Never publish a proof package.**
- **Variants:** CI-only and developer tools, container images, Maven and Gradle repository order, Git submodules.

### PB-SC-2 Typosquatting and invented package names
CWE-1357, CWE-829 · CAPEC-630 · T1195.001 · see 11
- **Attacker:** registers look-alike names, or names that AI assistants and copied snippets tend to invent.
- **Find:** compare each direct dependency with the intended project (publisher, repository, history); commands in docs,
  scripts and CI that install unpinned names.
- **Confirm:** metadata review without installing the suspect package.
- **Variants:** editor extensions, MCP servers, actions, `npx`/`pipx` one-off runs.

### PB-SC-3 Malicious or hijacked dependency
CWE-506 · CAPEC-446, CAPEC-442 · T1195.001 · see 11
- **Attacker:** a maintainer account or release is compromised; install scripts or runtime code steal secrets.
- **Find:** install scripts, new or recently transferred maintainers, unexpected network or process use, lockfile changes
  nobody reviewed, automatic merging of updates.
- **Confirm:** read the published package contents in a throwaway folder with no credentials, scripts disabled. Do not
  execute suspected malware.
- **Variants:** vendored code, prebuilt binaries, post-checkout hooks, native modules.

### PB-SC-4 Release and distribution channel compromise
CWE-494, CWE-353 · CAPEC-669 · T1195.002, T1554 · see 11, 25
- **Attacker:** alters what users download: release assets, registry package, store upload, update feed, install script.
- **Find:** who can publish, 2FA, signing and provenance, whether consumers verify anything, reproducibility.
- **Confirm:** verify signatures and checksums of the current artefacts against a build from the tagged commit.
- **Variants:** mirrors, documentation install commands, CDN-hosted scripts.

---

## After the pass

- Add each finding with its `PB-` ID, CWE, CAPEC and ATT&CK IDs (`templates/finding.md`).
- Search for the siblings named under *Variants* before closing the technique, and again after the fix.
- Fill the coverage table. "Not found" without saying what was examined counts as "not verified".
