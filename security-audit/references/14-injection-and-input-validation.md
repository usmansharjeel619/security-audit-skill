# Input validation and injection

Maps to: OWASP A03 (Injection), A10 (SSRF), API7/API10, ASVS V5, CWE-20/74/78/79/89/90/94/22/502/611/918/1336.

Rule: **every value from outside the trust boundary is hostile until validated, and must be encoded or parameterised
for the sink it reaches.** Method: find sinks, trace backwards to sources.

## Sources (where hostile data enters)

HTTP path/query/body/headers/cookies, multipart fields and filenames, WebSocket and push messages, deep-link and intent
extras, IPC messages, CLI arguments and environment, files and archives, database rows written by other users, email
and SMS content, webhooks, third-party API responses, **AI model output** (see 21), clipboard, QR codes, URL schemes.

## Sinks and what to grep for

| Class | Sinks (grep) | Safe pattern |
|---|---|---|
| **SQL injection** | string-built queries: `` `SELECT ... ${x}` ``, `"... " + x`, `.query(`, `.exec(`, `.raw(`, `sequelize.literal`, `knex.raw`, `$queryRawUnsafe`, f-strings in `cursor.execute`, dynamic `ORDER BY`/column/table names, `LIKE` wildcards | parameterised/prepared statements; allowlist identifiers; escape `%`/`_` for LIKE when needed |
| **NoSQL injection** | Mongo `find(req.body)`, `$where`, `$ne`/`$gt` operators accepted from JSON, `$regex` from input | cast to string/number, strip operators, schema validation |
| **OS command injection** | `exec`, `execSync`, `spawn(..., {shell:true})`, `child_process`, `os.system`, `subprocess(shell=True)`, `Runtime.exec`, backticks, `system()` | `execFile`/argument arrays, no shell, allowlist args, `--` before user args |
| **Code/eval/template injection** | `eval`, `new Function`, `vm`, `setTimeout(string)`, `require(userInput)`, template engines compiling user text (Handlebars/Pug/EJS/Jinja `render_template_string`), expression languages | never compile user input; sandbox is not a boundary |
| **XSS** | `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*`, `href`/`src` from user (`javascript:`), unsanitised markdown/HTML rendering, `jQuery.html`, server templates with unescaped output (`{{{ }}}`, `|safe`, `<%- %>`), `postMessage` handlers without origin check, WebView `loadData`/`evaluateJavascript` | contextual output encoding; framework auto-escape; DOMPurify/allowlist sanitiser; CSP (18) |
| **SSRF** | `fetch(userUrl)`, `axios.get(url)`, `request`, image/PDF/URL "fetch preview", webhooks, "import from URL", RSS, OAuth callbacks, headless browser/`puppeteer.goto`, XML external entities, SVG/HTML-to-PDF renderers | allowlist hosts/schemes; resolve DNS and block private/loopback/link-local/metadata ranges (127/8, 10/8, 172.16/12, 192.168/16, 169.254.169.254, ::1, fc00::/7), re-check after redirects, no redirects or re-validate each; timeouts and size caps; IMDSv2 |
| **Path traversal / LFI** | `fs.readFile(path.join(base, userInput))`, `sendFile`, `res.download`, `express.static` with dotfiles, zip entries, `open(userPath)`, `File(userPath)`, `../`, `%2e%2e`, absolute paths, symlinks, Windows `..\`, drive letters, device names | generate server-side names (UUID); `path.resolve` then verify the prefix; reject separators; `realpath`; never serve from the project root |
| **Deserialization** | `pickle.loads`, `yaml.load` (non-safe), `ObjectInputStream`, `unserialize`, `node-serialize`, `vm.runInNewContext` on JSON, BinaryFormatter, Marshal | JSON with schema validation; safe loaders; signed payloads |
| **XXE / XML** | XML parsers with DTD/entities on, SOAP, SAML, SVG, DOCX/XLSX | disable DTDs and external entities |
| **LDAP/XPath/Header/Log/CRLF injection** | string-built filters; user text in HTTP headers, `Location`, emails (`\r\n`); user text in log lines | encode; reject CR/LF; structured logging |
| **ReDoS** | nested quantifiers on user input `(a+)+`, backtracking regex on long strings | linear-time regex (RE2), length caps, timeouts |
| **Open redirect** | `res.redirect(req.query.next)`, `returnUrl`, OAuth redirect params | allowlist or relative-only paths |
| **Prototype pollution (JS)** | recursive merge/`Object.assign`/lodash `merge`/`set` on user JSON, `__proto__`, `constructor.prototype` | schema validation, `Object.create(null)`, freeze, patched libs |
| **Mass assignment** | spreading request bodies into models | allowlist (see 13) |
| **Email/SMS injection** | user text in headers or templates; recipient from input | fixed templates; validated recipients; rate limits |
| **Format-string / integer / buffer** (native code) | `printf(user)`, unchecked sizes, `memcpy`, unsafe Rust blocks | bounds checks, safe APIs |

## Validation rules

- Validate **on the server**, at the boundary, with a schema (zod, joi, ajv, pydantic, JSON Schema): type, length, range, format, enum, required, unknown-field policy (reject or strip).
- Allowlist beats blocklist. Canonicalise before validating (decode once, normalise Unicode, resolve paths).
- Limit sizes everywhere: body, JSON depth, array length, string length, upload size, number of fields, header size, WebSocket frame size.
- Numbers: reject NaN/Infinity/negative where wrong; use integers (minor units) for money; guard overflow.
- Dates and IDs: parse strictly; reject unexpected formats.
- Content type: do not trust `Content-Type`/extension; sniff magic bytes for uploads (22).
- Error handling: validation failures return generic 400 without internals; no stack traces.

## How to test (local/authorised only)

Send typical payloads to each input: `'`, `" OR 1=1 --`, `{"$ne":null}`, `;id`, `$(id)`, `{{7*7}}`, `<img src=x onerror=...>` with a harmless marker, `../../etc/passwd`, `http://127.0.0.1:…`, a 10 MB string, deeply nested JSON, Unicode normalisation tricks. Do it against a local instance with throwaway data. Watch for errors, timing, reflected output, outbound requests.

## Fix and regression tests

Parameterise, encode, allowlist, centralise validation. Tests: one injection payload per sink in the integration suite expecting 400 or inert storage; SSRF test with loopback/metadata/redirect URLs; traversal test with `../` and encoded variants; XSS test that stored markup renders escaped.
