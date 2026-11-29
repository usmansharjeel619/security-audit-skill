# Secrets and git history

Maps to: OWASP A02/A05 (config), CWE-798, CWE-312, MASVS-STORAGE/CODE.

## Method

1. **Working tree.** Run gitleaks/trufflehog, or `scripts/scan.py secrets`. Then grep by hand for: `password|passwd|secret|token|api[_-]?key|private[_-]?key|bearer|authorization|credentials|connection[_-]?string|DATABASE_URL|mongodb(\+srv)?://|postgres(ql)?://|redis://|amqp://`.
2. **Sensitive files present:** `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_rsa*`, `*.ppk`, `service-account*.json`, `google-services.json`, `GoogleService-Info.plist`, `*.tfstate`, `*.tfvars`, `.npmrc`, `.pypirc`, `.netrc`, `.htpasswd`, database dumps and `*.sql`, backups, `*.har`, `*.log`.
3. **Git history, all branches and tags** (`git log --all`): a secret deleted in a later commit is still leaked.
   - Files ever added: `git log --all --diff-filter=A --name-only --format='commit:%h'`.
   - Content: gitleaks/trufflehog history mode or `scripts/scan.py history`; targeted `git log --all -p -S'<token prefix>' --oneline` (do not print the diff body; read it, extract only path, commit, line).
   - Also check: stashes (`git stash list`), reflog, unreachable objects (`git fsck --lost-found`), submodules, and other remotes/forks if reachable.
4. **Build artefacts and bundles:** unpacked APK/IPA/Electron `app.asar`/`dist/`/source maps/docker layers (`docker history --no-trunc`), CI logs and artefacts, uploaded releases. Frontend bundles can contain server secrets by mistake (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_` prefixes are shipped to every user). The same artefacts can also **lack** code or settings that the source has: check that too (25).
5. **Config loader:** read every environment variable the app uses (config file). Note each secret, where it is set (server `.env`, CI secret, cloud secret manager), file permissions, who can read it, and whether a default value or fallback is hard-coded (`process.env.X || "dev-secret"` is a finding).
6. **Other places:** README and docs, example files with real values, Postman/Insomnia collections, test fixtures, Docker `ENV`/`ARG`, Compose files, Kubernetes manifests, Terraform state, mobile `strings.xml`/`Info.plist`/`app.json`/`eas.json`, CI config, notebooks, screenshots.
7. **`.gitignore` coverage:** `.env*` (with `!.env.example`), keys, keystores, `*.log`, local DBs, build output, IDE folders, `release/`, credentials folders. Nested `.gitignore` files count. `git ls-files` shows what is actually tracked; a tracked file stays tracked even if later ignored.
8. **Git hygiene controls:** pre-commit secret scanning, CI secret scanning, push protection (GitHub secret scanning), CODEOWNERS for sensitive paths.

## Classify what you find

| Type | Rating |
|---|---|
| Valid production secret/key (cloud, DB, payment, AI, signing) in repo or history | Critical if the repo is public or widely shared; High if private. Fix = **rotate now**, then clean. |
| Same, but verified revoked / expired | Info (note rotation evidence) |
| Test/sandbox key (Stripe `sk_test_`, local dev password) | Low–Info; confirm it is really non-production |
| Signing key / keystore in repo | High–Critical (anyone can sign updates); fix = new key if possible, otherwise restrict access |
| Public-by-design identifier (Firebase web config, publishable keys, AdMob app IDs, Sentry DSN, Maps key with restrictions) | Info; check restrictions exist |
| Placeholder / example / hash of a test value | False positive: note and drop |
| Secret shared in chat or tickets | Treat as leaked: rotate |

## Fix

1. **Rotate/revoke first** (owner action in the provider console); a leaked value is compromised no matter what you do to the repo. Check provider logs for use of the old key.
2. Move to environment variables or a secret manager; fail fast when a required secret is missing; no fallbacks.
3. Add ignore rules, `.env.example` with placeholders, pre-commit hook and CI secret scan.
4. **History rewrite** (`git filter-repo`, BFG) only with the owner's approval: it is outward-facing (force push, everyone re-clones, forks keep the data). Rotation is the real fix; rewriting is hygiene.
5. Restrict keys that must ship in a client (package name + SHA-1, HTTP referrers, API restrictions, quota caps).
6. Regression test: a CI secret scan that fails the build; a unit test that the app refuses to start without the secret.

## Evidence template

`path:line` · rule · length · fingerprint · commit(s) where added/removed · still valid? (Unknown/Yes/No: say how checked) · where else used.
