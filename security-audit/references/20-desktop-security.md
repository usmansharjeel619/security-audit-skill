# Desktop application security (Electron, Tauri, native Windows/macOS/Linux)

Maps to: OWASP ASVS (V1, V10, V14), Electron security checklist, CWE-250/94/829/494/427.

## Electron

Check `main` process creation of every `BrowserWindow`/`BrowserView`/`<webview>` and `session` setup.

| Setting / area | Required |
|---|---|
| `contextIsolation` | `true` (default since 12). `false` = High when any remote or user content is rendered |
| `nodeIntegration` | `false` in every renderer, including child windows and `webview`s; `nodeIntegrationInWorker`/`InSubFrames` false |
| `sandbox` | `true` (default since 20) |
| `webSecurity` | never `false`; `allowRunningInsecureContent` false; `experimentalFeatures` off |
| `enableRemoteModule` / `@electron/remote` | off; if used, per-window and minimal |
| Preload scripts | expose a **narrow, validated API** through `contextBridge.exposeInMainWorld`; never expose `ipcRenderer` itself, `require`, `fs`, `shell` or generic "invoke any channel" wrappers |
| IPC (`ipcMain.handle/on`) | treat every message as untrusted input: validate sender (`event.senderFrame.url`/origin), validate arguments with a schema, allowlist channels, no dynamic channel names from the renderer, no handlers that run arbitrary file/shell/network requests |
| Navigation | `will-navigate` and `setWindowOpenHandler` allowlist; deny new windows by default; no `loadURL` of untrusted input; `shell.openExternal` only for allowlisted `https:` (and `mailto:`) URLs, never user-controlled schemes (`file:`, `smb:`, custom handlers can run code) |
| Remote content | prefer none; if loaded: HTTPS, pinned origin, CSP, `sandbox`, no preload exposure |
| CSP | strict meta/header in renderer HTML; no `unsafe-eval`; no inline scripts |
| Custom protocols | `protocol.registerFileProtocol` and friends validate and normalise paths (traversal) |
| Permissions | `session.setPermissionRequestHandler` deny by default; no blanket allow for notifications/media |
| Fuses | `@electron/fuses`: `RunAsNode` off, `EnableNodeCliInspectArguments` off, `EnableEmbeddedAsarIntegrityValidation` on, `OnlyLoadAppFromAsar` on |
| DevTools / debugging | disabled in production (`--inspect`, remote debugging port) |
| Electron version | supported (latest 3 majors get security fixes); Chromium bugs matter |
| `app.asar` | contains no secrets; unpack-able by anyone |

## Tauri

`tauri.conf.json`: `allowlist`/capabilities and permission scopes minimal; `dangerousRemoteDomainIpcAccess` absent; CSP set (`security.csp`); `dangerousDisableAssetCspModification` false; commands (`#[tauri::command]`) validate all arguments and paths, return errors without internals; fs/shell/http scopes narrowed to specific paths/commands; `shell.open` scope restricted; updater with signature public key set; no remote URLs with IPC access.

## Native desktop (WPF/WinForms/Qt/Swift/GTK/C++/Java Swing)

- Installers and privileges: runs as the user, not admin; no unnecessary services running as SYSTEM/root; installer writes to protected locations (not user-writable `Program Files` subfolders → DLL planting); unquoted service paths; DLL search order; `LD_LIBRARY_PATH`/`PATH` hijack; setuid binaries.
- Local IPC: named pipes, sockets, localhost HTTP servers: bind to `127.0.0.1` only, authenticate peers (token/ACL), check `Origin`/`Host` (DNS rebinding), no wildcard CORS; file permissions on sockets.
- Local storage: credentials in OS stores (DPAPI/Credential Manager, Keychain, libsecret), not config files; app data folder ACLs; SQLite files with sensitive data encrypted.
- Protocol/file-type handlers: registered URL schemes and file associations treat arguments as hostile (command-line injection via URL → exe arguments).
- Memory safety in native code: bounds checks, integer overflows, unsafe string functions; fuzz parsers if feasible.
- Debug/test hooks and developer menus removed from production.

## Updates and distribution (all desktop)

- **Auto-update must verify signatures** of the update artefact and metadata (Electron `electron-updater`: code-signed installers + `latest.yml` hashes over HTTPS; Squirrel; Sparkle EdDSA key; Tauri updater pubkey); HTTPS-only update feed; no downgrade attacks (version monotonic); update server compromise must not equal RCE on every client.
- Code signing: Windows Authenticode, macOS Developer ID + notarisation, Linux package signatures; signing keys outside the repository and CI logs (10, 25); timestamping.
- Release channel integrity: who can upload to the release bucket/GitHub release; 2FA; provenance.
- Installer integrity pages: hashes published via a trusted channel.
- Telemetry/crash reports: no sensitive content (16).

## Review procedure

1. Grep `BrowserWindow`, `webPreferences`, `nodeIntegration`, `contextIsolation`, `contextBridge`, `ipcMain`, `shell.openExternal`, `loadURL`, `webview`, `protocol.`, `setPermissionRequestHandler`, `autoUpdater`, `fuses`.
2. Map every IPC channel to its handler and its argument validation, and to what the handler touches (fs, shell, network, DB).
3. List every place remote or user-supplied content is rendered (markdown, HTML emails, chat messages, web pages) and the XSS → RCE path (XSS in Electron with nodeIntegration or an over-broad bridge = remote code execution).
4. Read the updater configuration and the release pipeline.

## Fix and regression tests

Harden `webPreferences`, shrink the bridge, schema-validate IPC, sender checks, navigation allowlist, signed updates.
Tests: unit tests for IPC validators with hostile arguments; a startup test asserting `webPreferences` flags on all
windows (a `grep`/AST CI check for `nodeIntegration: true`); updater test with a tampered artefact.
