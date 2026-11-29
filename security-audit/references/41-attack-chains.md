# Attack chains: what the small findings add up to

Attackers do not stop at one bug. A Low that leaks an identifier and a Medium that forgets a limit can together be an
account takeover. After the checklists and the attacker pass, ask what each finding **gives** and which other finding
**needs** exactly that.

Chains are analysis. Verify each link separately and safely (`42-safe-verification.md`); run a whole chain only on a
local copy with test accounts.

## Method

1. **Describe each finding as a step** (include Info observations and normal product features):

   | Finding | Position needed (precondition) | Capability gained | Needs a victim? | Reliability |
   |---|---|---|---|---|
   | `API-2` | anonymous | learns which emails have accounts | no | always |
   | `API-5` | knows an account email | unlimited code guesses | no | needs many requests |

2. **Connect gives → needs.** Start at positions an outsider can hold (anonymous, free account, malicious app, fork
   pull request, compromised dependency, low-privilege shell) and walk towards the assets in the threat model. Also
   work backwards from each crown-jewel asset.
3. **Look for these primitives**, which turn small bugs into large ones:

   | Primitive | Typical weak sources |
   |---|---|
   | Identify a target | enumeration, verbose errors, public IDs, exposed metadata |
   | Obtain a secret or token | logs, URLs, referrers, backups, client storage, redirect leaks |
   | Act as someone else | XSS, CSRF, session reuse, linking flaws, trusted headers |
   | Widen rights | mass assignment, loose roles, broad tokens, sudo or writable files |
   | Reach inside | SSRF, local servers, CI jobs, webhooks |
   | Remove a brake | missing rate limit, no alerting, spoofable client IP, unlimited guests |
   | Persist or spread | update channels, OTA publish rights, service files, stored script |

4. **Test the joins.** For every arrow, check that the output really is usable as the next input: same environment, same
   user, still valid when used, not blocked by a control between them. Most imagined chains fail here.

## When it is a chain

Create a chain only if **all** are true:

- every link is a recorded finding, or a stated, verified product behaviour;
- each step's output satisfies the next step's precondition, with no assumed extra capability;
- the end result is worse than the worst single link, **or** the chain shows that a link rated for "theory" is in fact
  reachable;
- assumptions (an outside compromise, a victim's click, a configuration you could not check) are written down.

Otherwise mention the relationship in the finding and stop.

## Scoring a chain

Score the **end-to-end scenario as if it were one vulnerability**. Never add or average the link scores.

| CVSS v3.1 metric | Take it from |
|---|---|
| Attack Vector | how the **first** step is reached |
| Privileges Required | what the attacker must already hold before the first step |
| User Interaction | Required if **any** step needs a victim to act |
| Attack Complexity | High if any step depends on conditions the attacker cannot control (winning a narrow race, a third party being compromised first, a non-default setting that may be absent, many tries inside a short window) |
| Scope | Changed if the chain crosses into another security authority (browser to server, app to cloud account, CI to users' devices, service user to root) |
| Confidentiality, Integrity, Availability | the **final** state, including how many users it reaches |

With CVSS v4.0, put external preconditions under Attack Requirements (AT) and rate the subsequent system separately.

Then:

- **Severity** = the higher of the chain's band and the highest single link. Adjust for project reality as in `03`, and
  say why.
- **Confidence** = that of the **weakest** link. Run end to end locally = Confirmed; each link confirmed but never run
  together = Likely; any link only Possible = Possible, listed under follow-up.
- **Effort and visibility** (one line): steps, requests, time, tools, and whether anything would log or alert.

## Record format

Chain IDs are `CH-<n>`. Links keep their own IDs, severities and fixes.

```markdown
### CH-1: <what the attacker ends up with>

| | |
|---|---|
| **Severity / Confidence** | High · Likely |
| **Vector** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` = 7.4 |
| **Start → end** | anonymous → control of any account whose email is known |
| **Links** | API-2 (Low) → API-5 (Medium) |
| **Assumptions** | code lifetime as in the repository's default configuration |
| **Cheapest break** | per-account attempt limit (API-5) |
| **End-to-end test** | `tests/security/ch-1.test.ts` (local, test accounts) |
| **Status** | Open |
```

## Fixing chains

1. List which link appears in the most chains and which is cheapest to close. **Break the chain first** at the cheapest
   strong point, then still fix every other link on its own merits: one surviving link is half of the next chain.
2. A rate limit or a warning slows a chain; removing the capability breaks it. Say which you did.
3. After each fix, re-walk every chain that used the finding, including substitutes: is there another way to get the
   same capability?
4. A chain is closed only when a test shows the end state is unreachable, not when one ticket is closed.

## Worked examples (hypothetical)

Scores show the method. Your project's data and controls decide the real ones.

### 1. Enumeration + unlimited one-time codes → account takeover

| Link | Alone | Gives |
|---|---|---|
| Sign-in answers differ for unknown emails (PB-ID-3) | Low | list of real accounts |
| Code check has no per-account limit; resending issues a fresh code (PB-ID-3) | Medium | repeated guessing |

Anonymous start, no victim action. Success needs many tries inside code lifetimes, so complexity is High:
`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` = **7.4** (High). If the arithmetic (code space, lifetime, allowed request rate)
shows success is routine, complexity is Low: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = **9.1** (Critical). Do that
arithmetic in the report instead of guessing against any system. Break: one atomic attempt budget per account across
codes.

### 2. Open redirect + loose redirect matching → sign-in code stolen

| Link | Alone | Gives |
|---|---|---|
| `/out?to=` redirects anywhere (PB-WEB-4) | Low | trusted URL that leaves the site |
| OAuth redirect URI matched by prefix (PB-ID-2) | Medium | code can be sent to `/out` |
| Public client without PKCE (PB-ID-2) | Medium | a captured code is redeemable |

The victim clicks one link: `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` = **8.1** (High). Break: exact redirect-URI matching.
Still add PKCE and remove the open redirect. The join to verify: does the code survive the second redirect in the query
or fragment? If not, this is not a chain.

### 3. URL preview + metadata service + broad role → all stored files

| Link | Alone | Gives |
|---|---|---|
| Link preview fetches any URL (PB-SRV-5) | Medium | requests from inside the network |
| Instance metadata answers without the hardened token mode (PB-INF-6) | Low | workload credentials |
| Workload role can read and write every bucket (PB-INF-6) | Medium | all files and backups |

Any signed-in user, scope changes from app to cloud account: `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N` = **9.6**
(Critical). Verify each link without touching the cloud: validator test with a local canary listener, IaC review of the
metadata options and of the policy. Confidence stays Likely until the owner confirms the deployed settings.

### 4. Compromised action + broad token + unscoped publish secret → code on every phone

| Link | Alone | Gives |
|---|---|---|
| Third-party action referenced by tag (PB-CI-3) | Medium | new code in the job if the tag moves |
| No `permissions:` block, write-capable default token (PB-CI-4) | Medium | push to the repository |
| OTA publish token available to all jobs; updates unsigned (PB-CI-4, PB-MOB-6) | Medium | ship a bundle to installed apps |

Requires an outside compromise first (High complexity): `AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` = **9.0** (Critical).
Break: pin to commit SHAs, and move the publish token into a protected environment. Signing updates closes the end
state even if the token leaks. Verify by reading the workflows; nothing needs to be published.

### 5. Download traversal + readable secrets + writable root script → server takeover

| Link | Alone | Gives |
|---|---|---|
| Download route allows `..` for a signed-in user (PB-SRV-6) | Medium (High if it reaches secrets) | read files as the service user |
| Environment file holds a deploy user's password (PB-INF-5) | Low | shell as deploy user, if password SSH is on |
| Deploy user may run, as root, a script it can edit (PB-INF-2, PB-INF-4) | Medium | root |

`AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` = **9.9** (Critical) **only if** password SSH is enabled. If that cannot be
checked, confidence is Possible for the full chain: report the traversal and the sudo rule at their own severity and ask
the owner to confirm the setting. Never test by logging in with the found password.

### 6. Not a chain

Verbose stack traces (Low) + an old test-only dependency with a code-execution advisory (Low). Nothing the trace reveals
makes the test dependency reachable in production. Do not combine them to make the report look worse.

Watch the opposite mistake too: "self-XSS" looks harmless, but with login CSRF (the attacker signs the victim into the
attacker's account, where the script is stored) it can be a real chain. Check joins both ways before dismissing.
