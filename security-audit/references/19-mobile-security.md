# Mobile security (Android, iOS, React Native, Expo, Flutter, native)

Maps to: OWASP MASVS v2 (STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY), OWASP Mobile Top 10, MASTG.
Server-side issues are covered in 12–17; this is what is specific to the client.

**Assume the app binary and everything in it is public, and the device may be rooted, shared or lost.** Anything the
client does for security (checks, price, entitlements, rate limits, API keys) must be enforced again on the server.

## Inventory first

Platform(s) and toolkit; `AndroidManifest.xml` (merged manifest from the built APK if possible), `Info.plist`,
entitlements, `app.json`/`app.config.*`, `eas.json`, `build.gradle`, `Podfile`, `pubspec.yaml`, native modules (own
and third-party), SDK list (ads, analytics, crash, push, auth, payments), backend endpoints called, deep-link
schemes/domains, permissions, WebViews, build variants, signing setup.

## MASVS-STORAGE

- Tokens, passwords, keys, PII only in **Keychain (iOS) / Keystore + EncryptedSharedPreferences or SecureStore (Android/Expo)**; not in `AsyncStorage`, `SharedPreferences`, `UserDefaults`, SQLite, files, Realm without encryption, logs, clipboard, or screenshots.
- `android:allowBackup="false"` (or `fullBackupContent`/`dataExtractionRules` excluding sensitive data); iOS files marked `isExcludedFromBackup`/data-protection class `complete`.
- Cache and temp: images, documents, voice notes, downloads saved where other apps/shared storage can read? Scoped storage used? World-readable files? Files cleared on logout and account deletion?
- Logs: no `Log.d`/`console.log` of tokens, PII, request bodies in release builds (strip with Proguard/Babel plugin).
- Screens: sensitive screens use `FLAG_SECURE`/screenshot blocking and blur in the app switcher where warranted; keyboard cache disabled for sensitive inputs (`secureTextEntry`, `autoComplete`, `importantForAutofill`).
- Notifications: no sensitive content on the lock screen unless the user opted in.

## MASVS-CRYPTO (see 15)

No hard-coded keys/IVs; Keystore/Keychain keys; modern algorithms; no custom crypto; random from the OS.

## MASVS-AUTH

Auth enforced by the server, not the app; biometric prompts bound to a Keystore/Keychain key (`setUserAuthenticationRequired`, `kSecAccessControl`) not just a boolean callback; session timeout; re-auth for sensitive actions; no offline "PIN is correct" flag trusted by the server; logout clears tokens and caches; guest/device accounts cannot be hijacked.

## MASVS-NETWORK

- TLS only. **Android:** `usesCleartextTraffic=false`, `network_security_config.xml` has no `cleartextTrafficPermitted="true"` and no user-CA trust in release (`<certificates src="user">`), debug overrides limited to debug builds. **iOS:** no `NSAllowsArbitraryLoads`, ATS exceptions minimal and justified.
- No disabled certificate or hostname validation (`TrustManager` accepting all, `HostnameVerifier` returning true, `rejectUnauthorized:false`, `NODE_TLS_REJECT_UNAUTHORIZED`, Flutter `badCertificateCallback`, OkHttp `.hostnameVerifier { _, _ -> true }`).
- Pinning for high-value apps (public-key pinning with a backup pin and an update path); note if absent (Low–Medium by data sensitivity), and that pinning is not a substitute for server-side checks.
- WebSocket and live-audio channels use `wss://`; tokens not in URLs that appear in logs.
- Only the intended backend hosts are called; no secrets or AI keys in the app; third-party SDK endpoints reviewed.

## MASVS-PLATFORM (IPC, deep links, WebViews, permissions)

- **Android components:** every `<activity>`, `<service>`, `<receiver>`, `<provider>` with `android:exported="true"` (or an intent filter on API < 31) is deliberate, protected by a signature permission or validates the caller and input. `ContentProvider` with `grantUriPermissions`/path traversal (`openFile`) and SQL injection in `query`. PendingIntents `FLAG_IMMUTABLE`, explicit intents. Broadcast receivers with sensitive data are not world-receivable.
- **Deep links and URL schemes:** App Links/Universal Links (verified, `autoVerify`, `apple-app-site-association`) preferred over custom schemes; every link parameter validated as hostile input; no auth tokens, one-time codes or sensitive actions executed from a link without confirmation; no open redirect into WebViews; link hijacking by a malicious app registering the same scheme.
- **WebViews:** `setJavaScriptEnabled` only if needed; `setAllowFileAccess(false)`, `setAllowUniversalAccessFromFileURLs(false)`, `setAllowFileAccessFromFileURLs(false)`; `addJavascriptInterface` only for trusted content, minimal API, `@JavascriptInterface` methods safe; load only allowlisted HTTPS origins; `shouldOverrideUrlLoading`/navigation allowlist; no `loadUrl` from untrusted intent extras; safe-browsing on; remote debugging off in release; cookies and storage cleared on logout. iOS `WKWebView` message handlers validate origin; no `UIWebView`.
- **Permissions:** only what is used; runtime rationale; no `READ_SMS`, `READ_CONTACTS`, `ACCESS_BACKGROUND_LOCATION`, `MANAGE_EXTERNAL_STORAGE`, `SYSTEM_ALERT_WINDOW`, accessibility service without strong need (store policy risk too). Microphone/camera use indicators and stop on background.
- **Clipboard, share targets, file pickers, custom keyboards:** treat received content as untrusted; do not auto-paste secrets.
- **Tapjacking/overlay:** `filterTouchesWhenObscured` on sensitive buttons.
- **Push:** payload treated as untrusted; tokens registered to the authenticated user only; no sensitive data in payload.
- **Mini-apps / dynamic code:** code downloaded at runtime (CodePush/EAS Update/Expo updates, JS bundles, `DexClassLoader`) is signed and fetched over TLS from your own channel; update channel access restricted; who can publish an OTA update = who can run code on every phone.

## MASVS-CODE (build and dependencies)

- Release build: `debuggable=false`, `android:testOnly` absent, debug menus/dev servers/test endpoints/feature flags removed, staging URLs not default, source maps and symbol files not shipped unless intended, Hermes/R8/ProGuard on.
- Target SDK/min SDK current and supported (store requirements); iOS deployment target supported.
- Dependencies and native SDKs up to date and trusted (11); no unused SDKs with dangerous permissions.
- Input validation of all data from the server, files, QR codes, intents; safe parsers for archives/images/PDFs.
- Signing: keystore/signing keys protected, **not in the repository** (10); Play App Signing / Apple-managed signing; CI signing secrets scoped; certificate expiry tracked.
- Manifest hygiene: `android:exported` explicit, `networkSecurityConfig` set, `usesCleartextTraffic`, `allowBackup`, `debuggable`, `requestLegacyExternalStorage`, `taskAffinity`/`launchMode` hijack risk, `tools:replace` overrides of library security settings.

## MASVS-RESILIENCE (defence in depth, rate as Low/Info unless the app protects high-value assets)

Root/jailbreak, debugger, emulator and hook detection; Play Integrity / App Attest for backend requests that must come from the genuine app (cost-bearing APIs, anti-abuse); obfuscation; tamper detection. These raise attacker cost but never replace server-side controls.

## MASVS-PRIVACY (see 16)

Permissions and SDK data flows match store declarations; consent flows for ads/analytics; ad IDs; children's apps rules; data deletion in-app; clipboard/contacts access minimal.

## React Native / Expo / Flutter specifics

- `EXPO_PUBLIC_*`/`REACT_APP_*`/`--dart-define` values are in the bundle: no secrets. `app.json` `extra` is public.
- JS bundle readable: no logic that must stay secret; Hermes bytecode is not encryption.
- AsyncStorage is plaintext; use `expo-secure-store`/Keychain wrappers for tokens. Check `expo-secure-store` options (`keychainAccessible`).
- OTA update channel (`expo-updates`/CodePush): signing (`codeSigningCertificate`), channel/branch access.
- Deep links via `expo-linking` / `Linking`: validate, never trust params. `WebView` props: `originWhitelist`, `javaScriptEnabled`, `onMessage` origin checks.
- Native modules written in-house: review for input validation, thread safety, secrets in JNI/Swift, intents exposed.
- Flutter: `badCertificateCallback`, `SharedPreferences` for secrets, platform channels input validation, obfuscation flags (`--obfuscate --split-debug-info`).

## Static analysis steps (no device required)

1. Read manifest, plist, network config, gradle, app config and every native module.
2. If an APK/IPA is available: unpack (`apktool`, `unzip`), read the merged manifest (`aapt dump badging`), grep strings for URLs, keys and tokens (`apkleaks`, `strings`), check signing (`apksigner verify --print-certs`), run MobSF static.
3. Check that the package has what the source says it has: native and own modules, libraries, permissions and security settings (`25-cicd-and-release.md`, *Verify the shipped artefact against the source*). Class names may be shortened, so search for strings that survive the build.
4. Dynamic checks (traffic interception, Frida, storage inspection on a rooted/test device) → only on the owner's test device/build; otherwise list in **Not verified**.

## Fix and regression tests

Unit tests for token storage wrappers, deep-link parsers (hostile inputs), and URL allowlists; a CI lint that fails on
`usesCleartextTraffic="true"`, `debuggable`, `allowBackup="true"`, `NSAllowsArbitraryLoads`, and on secrets in
`app.json`; manifest-merging check in CI (print exported components and diff).
