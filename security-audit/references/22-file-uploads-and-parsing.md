# File uploads, downloads and parsing

Maps to: OWASP ASVS V12, CWE-434/22/409/79/611/502/918, API4.

## Upload checklist

- **Authentication and authorisation:** who may upload, to which object; ownership recorded; quotas per user (count and bytes); rate limits.
- **Size and count limits:** enforced by the server **while streaming** (reverse proxy `client_max_body_size`, framework limit, multipart parser limit), not after the file is in memory; max fields, max parts, max filename length; request timeout. Base64-in-JSON bypasses multipart limits: cap JSON body size too.
- **Type validation:** do not trust `Content-Type`, extension or client MIME. Allowlist types; verify **magic bytes**; re-encode images (re-save through a library to strip payloads and metadata); validate PDFs/Office files with a parser in a sandbox; reject polyglots; disallow active content (HTML, SVG with script, `.js`, executables, `.htaccess`, `.php`) unless intended and served safely.
- **Filename and path:** never use the client filename for storage; generate random names (UUID); keep the display name as metadata only; strip path separators, null bytes, Unicode direction overrides (RTL override tricks), Windows reserved names; no overwrite of existing files.
- **Storage location:** outside the web root; not executable (`noexec` mount / no execute permission, no handler mapping); private bucket with signed URLs rather than public-read; separate domain/origin for user content to isolate XSS (`usercontent.example.com`).
- **Serving:** `Content-Disposition: attachment` for untrusted types; correct `Content-Type` from your own detection; `X-Content-Type-Options: nosniff`; authenticated access with ownership check (see 13); `Cache-Control: private`; range requests safe; thumbnails and derivatives follow the same rules.
- **Archive handling (zip/tar/7z/docx/xlsx/apk):** zip-slip (`../` entries, absolute paths, symlinks), zip bombs (ratio and total uncompressed size, entry count, nesting depth), XML bombs (billion laughs) and XXE in Office/SVG, unpack in a temp sandbox with limits.
- **Image/media processing:** use maintained libraries with resource limits (pixel count, frames, duration, memory); ImageMagick/GhostScript/ffmpeg policies (disable dangerous delegates: MSL, EPS, URL fetch, `concat` protocol → SSRF/LFI); ffmpeg input from user must restrict protocols (`-protocol_whitelist file`); strip EXIF/GPS from images shared with others; timeouts and process isolation for conversion jobs.
- **Document processing/OCR/translate:** parsers run with CPU/memory/time limits; failures do not crash the main process; embedded macros and external links ignored; text extracted treated as untrusted (prompt injection, see 21).
- **Malware:** scan uploads if they are redistributed to other users (ClamAV or provider scanning); quarantine; user warnings.
- **Downloads and import by URL:** SSRF protections (14); size caps; redirects limited; content-type verified.
- **Resumable/chunked uploads:** upload IDs unguessable and bound to the user; chunk size/total caps; incomplete uploads expire and are cleaned; assembled file re-validated.
- **Deletion and retention:** deleting the parent record deletes files, derivatives and cache; orphan cleanup job; retention limit (16).
- **Race conditions:** time-of-check/time-of-use between validation and use; unique constraint on object names.
- **Logging:** log upload metadata (user, size, type, hash), not file contents.

## Download/export checklist

Exports (CSV/PDF/JSON dumps) contain only the caller's data; CSV formula injection neutralised (prefix `'` for cells beginning `=`, `+`, `-`, `@`, tab, CR); temporary export files are private, expire and are deleted; signed URL lifetimes short; no PII in file names.

## Testing (local or authorised staging, harmless files)

Upload: a renamed `.exe`/`.html` as `.jpg`; double extension `a.php.jpg`; filename `../../x`; 0-byte file; a file just over the limit; an SVG with a script; a very large pixel image (small file, huge dimensions, built locally); a zip with `../` entry; 1000 concurrent small uploads (locally only). Fetch the stored file as another user and anonymously.

## Fix and regression tests

Central upload middleware with allowlist + magic-byte check + random name + limits; private storage + authorised download route; processing in a worker with limits. Tests: each bad-file case rejected with 4xx and nothing written; ownership test on download; traversal filename test; size-limit test streaming a body over the cap; EXIF stripped test.
