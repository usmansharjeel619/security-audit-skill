# Common mistakes (read before you finish)

## False positives and over-claiming

- **Reporting scanner output as findings.** Confirm reachability. Dev-only, test fixture, example value, placeholder, or a public-by-design identifier is not a vulnerability.
- **Calling a public-by-design key a leak** (Firebase web config, publishable keys, AdMob/test ad unit IDs, Sentry DSN, restricted Maps keys). Check restrictions instead; rate Info.
- **Inflating severity** for header gaps and best practices; **deflating** a live key because "it's only staging" without proof.
- **"Might be vulnerable"** without a stated path. Either trace it to Confirmed/Likely or put it under "needs follow-up".
- **Claiming compliance** (GDPR/PCI/HIPAA) from a code review.
- **Counting documentation as configuration.** A runbook saying "SSH is key-only" is not proof the server is. Label: documented / in code / verified live.
- **Counting the UI as a control.** Hidden buttons, client-side checks and feature flags in the bundle are not authorisation.
- **Counting "encrypted" as "end-to-end".** Server-side encryption protects against stolen disks, not against the server operator or a compromised app.

## Missed classes

- Authorisation on **non-REST paths**: WebSocket messages, GraphQL fields, file download URLs, admin scripts, background jobs.
- **Second-order** issues: data stored safely, rendered unsafely later; stored URL fetched later (SSRF); filename used later in a shell.
- **Secrets in history, CI logs, artefacts, Docker layers, source maps, OTA bundles**, not just the working tree.
- **Removed features that left server-side remnants** (an old verification step whose bypass flag is still honoured).
- **Cost abuse**: unauthenticated or guest-accessible paid APIs; quotas that are checked after the call or are racy.
- **Real client IP behind proxies/CDN** for rate limits (spoofable `X-Forwarded-For`; everyone behind one proxy IP).
- **Third-party data flows** not in the privacy policy (AI, analytics, ads, crash, push).
- **Backups and logs** outliving "deleted" data.
- **Defaults in production**: debug flags, test OTPs, sample accounts, permissive CORS "for development".
- **Native/mobile config**: exported components, cleartext traffic, backup flags, deep-link handlers, WebView settings.
- **The pipeline**: `pull_request_target`, unpinned actions, long-lived cloud keys, OTA publish rights.
- **Dependencies that are fine in `package.json` but old in the lockfile** (or the reverse); transitive vulnerabilities in runtime code.
- **What the shipped package lacks:** an ignore rule or packaging filter dropped modules or security settings, while the
  tests passed on the source tree (25).
- **Committed generated content** (machine translations and the like) that nothing validates (21).

## Attacker-pass mistakes

- **Imagined chains:** joining findings whose output cannot really be used as the next input, or assuming a capability
  nobody showed.
- **Adding up severities** instead of scoring the end-to-end scenario.
- **Closing one variant:** the reported route is fixed while its export, socket, mobile or old-version sibling is open.
- **A reproduction that never failed,** or failed for a setup reason.
- **A "local" copy with production settings,** which sends real mail, spends money or changes live data.
- **Proving too much:** reading more data, sending more requests or using a stronger input than the proof needs.
- **Silent gaps:** techniques not checked are "not verified", not "clean".

## Process mistakes

- **Printing a secret** into the report, chat or a commit. Fingerprint only.
- **Testing against production** or sending requests to a live service "just to check". Do not.
- **Fixing before reporting**: the owner must see the picture first; fixes can change what is observable.
- **Changing files other people or agents are editing.** `git status` first; claim files.
- **Large fixes without tests**, or tests that pass without the fix (always watch the test fail first).
- **Fixing symptoms** (blocklist a payload) instead of the cause (parameterise, allowlist, authorise).
- **Silent behaviour change** for existing clients: published app versions keep calling old endpoints. Read the code
  that handles every changed error, response shape, auth rule or limit; a new error needs a readable message (30).
- **Findings silently dropped** between report and fix: reconcile every ID before reporting done (30).
- **Deploying without a way back:** no fresh backup, no rollback copy, or only a health check afterwards (30).
- **Assuming two green branches make a green merge** (31).
- **Silencing a Moderate build-tool advisory** with a forced major override or a days-old release (11).
- **Closing a finding as fixed on the strength of code alone** when the fix must be deployed, restarted or rotated to take effect. Keep: written · tested · deployed · verified live.
- **Empty "not verified" list.** There is always something you could not check.
- **Reports written only for developers or only for the owner.** Write both layers.
- **Splitting one root cause into ten findings** (or merging unrelated ones). One root cause, many locations.
- **Ignoring what is clean.** "Checked and found clean" with what was examined makes the report trustworthy and repeatable.
