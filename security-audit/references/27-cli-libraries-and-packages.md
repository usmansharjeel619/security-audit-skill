# CLIs, libraries, SDKs, plugins and packages

Maps to: CWE-78/22/94/829/1104, SLSA, secure-by-default design. For projects whose users are developers or other
programs.

## CLI and scripts

- **Arguments and environment:** treated as untrusted when the CLI is run by automation on attacker-influenced input (file names from CI, repo contents, issue titles). No `shell=True`/`exec` with string concatenation (14); use argument arrays; `--` end-of-options; validate paths (traversal, symlinks); refuse to follow symlinks out of the working directory when writing.
- **Files created:** temp files with `0600` and unpredictable names (`mkstemp`), no predictable `/tmp/name` (symlink attacks), cleanup on exit; output files do not overwrite without consent; config files with secrets written `0600`.
- **Secrets:** read from env/stdin/keyring, never required as command-line arguments (visible in `ps` and shell history); never printed in logs/`--verbose`/error output/crash dumps; telemetry opt-in and documented.
- **Network:** TLS verification on by default; update checks over HTTPS with signature verification; no `curl | sh` self-update; proxies honoured safely; no fetching and executing remote code.
- **Privilege:** does not need root; if it does, drops privileges; no setuid unless essential; no unsafe `sudo` invocations.
- **Config and plugins:** configuration in the working directory (`.toolrc`, `package.json` scripts, hooks) is code execution: warn or prompt before executing project-provided commands (trust model like git hooks / `direnv allow`).
- **Parsing:** file formats parsed with safe parsers and size limits (YAML safe load, XML without entities, archives with zip-slip protection).
- **Exit codes and failure modes:** fails closed on verification errors; errors do not leak secrets.

## Libraries and SDKs

- **Safe defaults:** secure by default (verification on, strict parsing, no dangerous options enabled by default); dangerous options clearly named (`unsafe_`, `dangerouslyAllow…`).
- **API misuse resistance:** typed inputs, no stringly-typed SQL/paths/commands, escaping done by the library where it builds output, constant-time comparisons for secrets, CSPRNG for IDs/tokens.
- **No global side effects/secrets:** no hidden network calls or telemetry on import; no reading of unrelated env vars or files; no logging of inputs that may be secret.
- **Resource safety:** bounded memory and recursion on untrusted input; decompression limits; ReDoS-free regexes; timeouts; cancellation.
- **Prototype pollution / unsafe merges (JS), pickle/unsafe deserialisation (Python), reflection and class loading (Java/.NET).**
- **Dependencies:** minimal, pinned ranges, audited (11); no install scripts; no vendored unpinned code.
- **Versioning and disclosure:** `SECURITY.md` with a reporting channel and supported versions; changelog flags security fixes; CVE process; yanking/deprecation process.

## Publishing and distribution

- Registry account 2FA, scoped publish tokens (automation tokens, not personal), trusted publishing/provenance where available.
- `files`/`.npmignore`/`MANIFEST.in`/`include`/`exclude` allowlist so tests, `.env`, keys, local config, source maps with secrets are not published (`npm pack --dry-run`, `python -m build` then inspect the sdist/wheel, `cargo package --list`).
- Package name squatting/typosquat defence; reserved names on other registries.
- Reproducible build, signed tags/releases, checksums, SBOM, provenance attestations (25).
- Install-time behaviour: no `postinstall` network or shell unless essential and documented.
- Licensing and notices (not security, but note unlicensed vendored code).

## Plugin/extension systems

Plugins run with the host's privileges: sandbox or permission prompts; manifest-declared capabilities; signature or
review; no auto-install from untrusted sources; version pinning; clear uninstall; isolate plugin crashes.

## Fix and regression tests

Argument-array refactors with tests passing hostile filenames (`; rm -rf`, spaces, quotes, leading `-`); tests that
secrets never appear in output or logs; tests for path traversal and symlink-following; test that the published
tarball file list matches an allowlist (CI check).
