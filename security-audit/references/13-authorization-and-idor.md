# Authorization, IDOR and tenant isolation

Maps to: OWASP A01 (Broken Access Control), API1 (BOLA), API3 (BOPLA), API5 (BFLA), ASVS V4, CWE-639/285/862/863/915.

Authorisation bugs are the most common serious findings and scanners find almost none of them. Do this by reading
every route.

## Method

1. From the attack-surface table, list every endpoint/message handler that **reads or changes** data. For each, write down three things: **who** may call it (role), **on which objects** (ownership/membership), **which fields** they may set or see.
2. Open the handler and confirm the code enforces all three on the server, using the **authenticated identity from the token/session, not from the request body, query or headers**.
3. Check the data layer: every query on user-owned tables filters by owner/tenant (`WHERE id = ? AND user_id = ?`). A lookup by ID alone followed by a later check is fragile; a missing check is a finding.

## Checklist

- **Object-level (IDOR/BOLA):** change every ID in path, query, body, header, WebSocket message, GraphQL variables and file name to another user's. Includes: chats/messages, files, photos, voice notes, documents, invoices, addresses, saved items, devices, sessions, exports, webhooks, AI conversations. Predictable IDs (integers, short codes) make it easy; UUIDs do not fix a missing check.
- **Function-level (BFLA):** admin/staff/moderator endpoints, plan-gated or paid features, internal routes, "debug" and "metrics" routes. Hidden from the UI is not protected. Check role is enforced on the server for each method (GET protected but PUT open is common).
- **Property-level (BOPLA / mass assignment):** can a user set `role`, `isAdmin`, `plan`, `credits`, `verified`, `ownerId`, `price`, `status` by adding it to a JSON body? ORMs and `Object.assign(user, req.body)`/`{...req.body}` are the usual cause. Use allowlists. Check responses do not return fields the caller should not see (password hashes, tokens, other users' emails/phones, internal flags).
- **Multi-tenant/groups/rooms/shared chats:** membership checked on every read, write, subscribe and file fetch; removal from a group takes effect at once, including live sockets; invitations and join codes are unguessable, expire and are rate-limited; a user cannot add themselves to someone else's room; admin of one room is not admin of another.
- **Relationship and contact features:** can anyone message/lookup anyone by user ID or phone/email? Does lookup leak existence, name, avatar, last-seen? Blocking works on all paths (messages, calls, files, presence)?
- **File and media access:** uploaded files served behind auth checks, not by guessable public URLs; signed URLs short-lived and scoped; no directory listing; deletion removes the file and the thumbnails.
- **Indirect references:** search, export, bulk and "list" endpoints return only the caller's data; pagination cannot be walked past the filter; cache keys include the user; CSV/PDF exports apply the same filter.
- **State changes across steps:** step 3 of a flow cannot be called without steps 1–2 (see 26); approval or verification flags cannot be set by the user.
- **Authorisation on the client only:** hidden buttons, role checks in the app, feature flags in the bundle: not controls.
- **Defaults:** new routes are denied unless explicitly allowed (central middleware, not per-route opt-in). Look for routes registered before the auth middleware, or on a router that skips it.
- **Service-to-service and background jobs:** run with a scoped identity, not a super-user; webhooks verify signatures and replay windows.
- **Cloud data stores:** Firebase/Firestore/Supabase/S3 rules or policies enforce the same checks (client-direct access bypasses your API).

## How to test

With two test users A and B (and an admin if any): create objects as A; try to read, edit, delete and list them as B, as an anonymous caller, and as a user with a lower plan. Diff the responses. Repeat per method. Automate it as an integration test matrix (route × actor → expected status) so it becomes the regression suite.

## Fix and regression tests

Central policy functions (`canRead(user, obj)`), ownership in the SQL `WHERE`, allowlisted DTOs for input and output,
deny-by-default router. Tests: for every route a "user B gets 403/404 on user A's object" case; mass-assignment test
that extra fields are ignored; role matrix test; socket test that a removed member stops receiving events.
Prefer 404 over 403 when existence itself is sensitive.
