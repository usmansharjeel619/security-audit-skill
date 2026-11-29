### <ID>: <Title in one line, states the problem>

| | |
|---|---|
| **Severity** | Critical / High / Medium / Low / Info (CVSS v3.1 ≈ x.x, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` or one-line reasoning) |
| **Confidence** | Confirmed / Likely / Possible |
| **Category** | e.g. Broken access control (CWE-639, OWASP A01 / API1 / MASVS-…) |
| **Location** | `path/file.ext:LINE` (add more lines for each location; commit id for history) |
| **Technique** | playbook `PB-…` · `CAPEC-…` · ATT&CK `T…` (— if none) |
| **Chains** | `CH-n` that use this finding, or none |
| **Status** | Open / In progress / Fixed (unverified) / Fixed and verified / Accepted risk / False positive / Needs owner action |

**What is wrong.** Two or three sentences, plain words.

**Exploit scenario.** Who (attacker type) does what, step by step, and what they get. Preconditions stated.

**Impact.** What is lost or abused (data, money, availability, trust) and how many users are affected.

**Evidence.** Quote at most 3 lines (no secret values; use `<REDACTED len=N fp=xxxxxxxx>`), or the command and the relevant output, or the reasoning path entry → sink.

```
<code or output, redacted>
```

**Fix.** The smallest correct change, in words and (if short) code. Mention who must act (agent / developer / owner) and effort (S/M/L).

**Reproduction / regression test.** The test that fails now and passes after the fix (name, location, assertion; see
`verification-test.md`).

**References.** CWE / OWASP / vendor advisory links.

**Fix record.** (filled in the fix phase) commit `<sha>` · files · test `<name>` failed before, passes after · variants
re-checked · verified how and when.
