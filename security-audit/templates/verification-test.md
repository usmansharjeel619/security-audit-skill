# Verification test: one reproduction per confirmed finding

The test states the **security property that must hold**. It fails before the fix, passes after it, and stays in the
suite. Rules: `references/42-safe-verification.md`.

## Record (copy into the finding or the fix log)

| | |
|---|---|
| **Finding / technique** | `API-3` · `PB-AZ-1` |
| **Property** | one sentence: what must never happen |
| **Environment** | in-process app, temporary database, fake providers (no network) |
| **Test** | `path/to/test::name` |
| **Command** | exact command |
| **Before the fix** | FAIL: the assertion message, redacted (a setup or import error does not count) |
| **After the fix** | PASS · full suite `<pass/fail>` · typecheck and lint `<result>` |
| **Variants covered** | each *Variants* item from the playbook: tested / not applicable / not tested and why |

## Shape

1. **Arrange:** isolated app, synthetic users, canary data. Assert the setup worked.
2. **Control:** the legitimate request succeeds (so a "fix" that breaks the feature fails the test).
3. **Attempt:** the hostile action, with a harmless marker.
4. **Assert the property:** refused **and** no side effect (data unchanged, provider not called, nothing written).

## TypeScript / JavaScript (`node:test`; the same shape works in Jest or Vitest)

`startTestApp` is your project's helper: the real app, a temporary database, fake providers.

```ts
// tests/security/api-3.test.ts
// API-3 · PB-AZ-1 · Property: a user cannot read or delete another user's invoice.
import { test } from "node:test";
import assert from "node:assert/strict";
import { startTestApp } from "../helpers.ts";

test("API-3: user B cannot read or delete user A's invoice", async (t) => {
  const app = await startTestApp();
  t.after(() => app.close());
  const a = await app.signUp("a@example.test");
  const b = await app.signUp("b@example.test");

  const created = await a.post("/invoices", { note: "CANARY-A" });
  assert.equal(created.status, 201, "setup failed");
  const path = `/invoices/${created.body.id}`;
  assert.equal((await a.get(path)).status, 200, "the owner must still have access");

  for (const res of [await b.get(path), await b.delete(path)]) {
    assert.ok([403, 404].includes(res.status), `expected a refusal, got ${res.status}`);
    assert.ok(!JSON.stringify(res.body ?? null).includes("CANARY-A"), "owner's data leaked");
  }
  assert.equal((await a.get(path)).status, 200, "B must not have deleted it");
});
```

Race condition: hold a dependency open so every request is inside the window, instead of hoping for timing.

```ts
// tests/security/bl-2.test.ts
// BL-2 · PB-BL-2 · Property: a single-use coupon is credited once, however many requests arrive together.
import { test } from "node:test";
import assert from "node:assert/strict";
import { startTestApp } from "../helpers.ts";

test("BL-2: parallel redeems credit the coupon once", { timeout: 10_000 }, async (t) => {
  const N = 10;
  let waiting = 0, settled = 0, credits = 0;
  let open!: () => void;
  const gate = new Promise<void>((resolve) => (open = resolve));
  const check = () => { if (waiting + settled >= N) open(); };
  const fallback = setTimeout(() => open(), 1000); // a fix that queues requests never reaches N

  const app = await startTestApp({
    ledger: { async credit() { waiting++; check(); await gate; credits++; } },
  });
  t.after(() => { clearTimeout(fallback); return app.close(); });
  const user = await app.signUp("a@example.test");
  const code = await app.seedCoupon({ uses: 1 });

  const results = await Promise.all(Array.from({ length: N }, () =>
    user.post("/coupons/redeem", { code }).finally(() => { settled++; check(); })));

  assert.equal(results.filter((r) => r.status === 200).length, 1, "exactly one redeem may succeed");
  assert.equal(credits, 1, "the ledger must be credited once");
});
```

## Python (pytest)

```python
# tests/security/test_upl_1_zip_slip.py
# UPL-1 · PB-SRV-6 · Property: extracting an upload never writes outside the destination folder.
import zipfile

import pytest

from app.uploads import UnsafeArchive, extract_upload  # the code under test


@pytest.mark.parametrize("entry", [
    "../canary.txt",
    "sub/../../canary.txt",
    "..\\canary.txt",
    "{tmp}/canary.txt",  # absolute path, still inside this test's temporary tree
])
def test_upl_1_entry_cannot_escape(tmp_path, entry):
    dest = tmp_path / "dest"
    dest.mkdir()
    canary = tmp_path / "canary.txt"
    canary.write_text("original")
    archive = tmp_path / "upload.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr(entry.format(tmp=tmp_path.as_posix()), "overwritten")

    with pytest.raises(UnsafeArchive):
        extract_upload(archive, dest)
    assert canary.read_text() == "original"


def test_upl_1_normal_archive_still_extracts(tmp_path):
    archive = tmp_path / "upload.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("docs/readme.txt", "hello")

    extract_upload(archive, tmp_path / "dest")
    assert (tmp_path / "dest" / "docs" / "readme.txt").read_text() == "hello"
```

## Kotlin (JUnit 4, local JVM test)

Keep the decision in plain Kotlin using `java.net.URI` so it runs without a device. If the code needs `android.net.Uri`
or a real activity, use Robolectric or an instrumented test on an emulator instead.

```kotlin
// app/src/test/java/com/example/security/Mob3DeepLinkTest.kt
// MOB-3 · PB-MOB-3 · Property: a deep link can open only our own HTTPS pages in the WebView.
package com.example.security

import com.example.DeepLinks // the code under test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class Mob3DeepLinkTest {
    @Test
    fun untrustedTargetsAreIgnored() {
        val hostile = listOf(
            "myapp://open?url=https://untrusted.example/",
            "myapp://open?url=https://app.example.com.untrusted.example/",
            "myapp://open?url=https://app.example.com@untrusted.example/",
            "myapp://open?url=https%3A%2F%2Funtrusted.example%2F",
            "myapp://open?url=http://app.example.com/",
            "myapp://open?url=javascript:void(0)",
            "myapp://open?url=file:///data/local/tmp/canary",
            "myapp://open?url=%zz",
        )
        for (link in hostile) assertNull("accepted: $link", DeepLinks.webViewTarget(link))
    }

    @Test
    fun ownPageStillOpens() {
        assertEquals(
            "https://app.example.com/help",
            DeepLinks.webViewTarget("myapp://open?url=https://app.example.com/help"),
        )
    }
}
```

## Findings with no code to test (configuration, pipeline, infrastructure)

The "test" is a repeatable check that fails now and passes after the change, run in CI where possible: a linter rule,
`scripts/scan.py workflows`, a manifest assertion, a policy check, or a command on a local replica with its expected
output. Record it in the same table.

```bash
# CI-2: no pwn-request or untrusted expression in a script. Non-zero exit until fixed, and if the scan itself fails.
out=$(python3 <skill-dir>/scripts/scan.py workflows .) || exit 2
! printf '%s\n' "$out" | grep -Eq "pwn-request|script-injection"
```

## Variants

Before closing the finding, add a case (or a line saying why not) for each *Variants* item of the playbook entry, and
search the code for sibling instances of the same pattern. A new instance is either added to this finding's locations
or opened as its own finding.
