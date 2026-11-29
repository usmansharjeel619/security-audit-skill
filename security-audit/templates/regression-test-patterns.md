# Regression-test patterns (adapt to the project's test framework)

Every fix gets a test that **fails without the fix and passes with it**. Run it against the unfixed code first.
Complete examples (TypeScript, Python, Kotlin) and the record to fill in: `verification-test.md`.
Use fake values and a fake provider; never real secrets or live services. Examples are in Node-style pseudo-code; the
shape applies to any language.

## Authorisation / IDOR
```js
test('user B cannot read user A object', async () => {
  const a = await signup(); const b = await signup();
  const obj = await api(a).post('/items', { name: 'x' });
  expect((await api(b).get(`/items/${obj.id}`)).status).toBe(404);   // or 403
  expect((await api(b).delete(`/items/${obj.id}`)).status).toBeOneOf([403, 404]);
  expect((await api(null).get(`/items/${obj.id}`)).status).toBe(401);
});
test('mass assignment ignored', async () => {
  const u = await signup();
  await api(u).patch('/me', { name: 'n', role: 'admin', plan: 'pro' });
  expect((await api(u).get('/me')).body).toMatchObject({ role: 'user', plan: 'free' });
});
```

## Authentication / OTP
```js
test('otp: wrong code limit', async () => {
  await requestCode(email);
  for (let i = 0; i < MAX; i++) expect((await verify(email, '000000')).status).toBe(400);
  expect((await verify(email, realCode)).status).toBeOneOf([423, 429]);   // locked even with the right code
});
test('tampered or alg=none jwt rejected', async () => {
  expect((await api(forgeNoneAlg(userId)).get('/me')).status).toBe(401);
});
```

## Injection / SSRF / traversal
```js
for (const p of ["' OR 1=1 --", '{"$ne":null}', '; id', '../../etc/passwd'])
  test(`hostile input inert: ${p}`, async () => expect((await api(u).get('/search').query({ q: p })).status).toBeLessThan(500));
test('ssrf blocked', async () => {
  for (const url of ['http://127.0.0.1:8787/', 'http://169.254.169.254/', 'http://[::1]/', 'file:///etc/passwd'])
    expect((await api(u).post('/fetch', { url })).status).toBe(400);
});
```

## Limits and cost
```js
test('quota enforced under parallel requests', async () => {
  const res = await Promise.all(Array.from({ length: LIMIT + 5 }, () => api(u).post('/ai', { text: 'hi' })));
  expect(res.filter(r => r.status === 200).length).toBe(LIMIT);
  expect(fakeProvider.calls).toBe(LIMIT);          // provider never called after quota
});
test('oversized body rejected while streaming', async () => expect((await bigBody(11 * MB)).status).toBe(413));
test('x-forwarded-for spoof does not reset limiter', async () => { /* same user, rotating header, still 429 */ });
```

## Secrets / logging
```js
test('logs contain no password, token or otp', async () => {
  const lines = captureLogs(); await login(email, 'S3cret-pass!'); 
  expect(lines.join('\n')).not.toMatch(/S3cret-pass!|Bearer\s+\S+|\b\d{6}\b/);
});
test('refuses to start without JWT secret', () => expect(() => loadConfig({})).toThrow(/JWT_SECRET/));
```

## Crypto
```js
test('tampered ciphertext fails', () => { const c = encrypt('x'); c[c.length-1] ^= 1; expect(() => decrypt(c)).toThrow(); });
test('nonce unique', () => expect(new Set(Array.from({length: 1000}, () => encrypt('x').slice(0,12).toString('hex'))).size).toBe(1000));
test('old key version still decrypts after rotation', () => { /* encrypt with v1, rotate, decrypt */ });
```

## Uploads
```js
test('rejects renamed executable', async () => expect((await upload(u, 'evil.exe', 'image/png')).status).toBe(415));
test('stores under random name; traversal name harmless', async () => { const r = await upload(u, '../../x.png', pngBytes); expect(r.body.path).not.toContain('..'); });
```

## Web headers / CORS / cookies
```js
test('security headers', async () => { const h = (await api().get('/')).headers; expect(h['x-content-type-options']).toBe('nosniff'); /* csp, hsts, … */ });
test('cors does not reflect arbitrary origin with credentials', async () => { const r = await api().get('/me').set('Origin','https://evil.test'); expect(r.headers['access-control-allow-origin']).not.toBe('https://evil.test'); });
```

## Client compatibility (new or changed errors)
```js
test('every server error code has a message in every shipped language', () => {
  for (const code of SERVER_ERROR_CODES)
    for (const lang of LANGUAGES) expect(userMessage(code, lang)).not.toMatch(new RegExp(`^$|${code}`));
});
```

## Generated content (machine translations and the like)
```js
const holes = (s) => (s.match(/\{\w+\}/g) ?? []).sort();         // match the project's placeholder syntax
const SCRIPT = { ar: /\p{Script=Arabic}/u, ru: /\p{Script=Cyrillic}/u, zh: /\p{Script=Han}/u };
test('generated strings are safe to ship', () => {
  for (const [lang, dict] of Object.entries(TRANSLATIONS))
    for (const [source, out] of Object.entries(dict)) {
      expect(out.trim()).not.toBe('');
      expect(holes(out)).toEqual(holes(source));
      expect(out).not.toMatch(/<\/?[a-z][^>]*>|<\|[^|]*\|>|`{3}/i);  // adjust if the source itself has markup
      if (SCRIPT[lang] && !NAMES_ONLY.has(source)) expect(out).toMatch(SCRIPT[lang]);
    }
});
```

## Shipped artefact (CI, after the build; Android example, bash)
```bash
set -euo pipefail
apk=path/to/release.apk; tmp=$(mktemp -d)
unzip -Z1 "$apk" > "$tmp/files"
unzip -p "$apk" 'classes*.dex' > "$tmp/dex"
for lib in libexample.so; do grep -q "/$lib\$" "$tmp/files" || { echo "missing library: $lib"; exit 1; }; done
for text in 'ExampleModuleName' 'Example module error text'; do          # strings that survive shrinking
  grep -aqF -- "$text" "$tmp/dex" || { echo "missing from code: $text"; exit 1; }
done
```

## Configuration lint (CI, language-independent)
- Fail if: `usesCleartextTraffic="true"`, `debuggable="true"`, `NSAllowsArbitraryLoads`, `nodeIntegration: true`, `rejectUnauthorized: false`, `verify=False`, `StrictHostKeyChecking=no`, `curl … | sh`, `permissions: write-all`, un-pinned third-party action, a secret pattern in the diff.
- `npm audit --omit=dev --audit-level=high` / `osv-scanner` exits non-zero.

## Infrastructure verification (staging)
`ss -ltnp` shows internal services only on 127.0.0.1; `stat -c '%a %U' .env` is `600 service`; `systemd-analyze security <unit>` below a threshold; `ufw status` default deny.
