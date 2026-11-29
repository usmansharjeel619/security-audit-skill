#!/usr/bin/env python3
"""security-audit helper: read-only, dependency-free (Python 3.9+, standard library only).

Subcommands
  detect     project types, stacks, manifests, entry points (start of every audit)
  secrets    scan the working tree for secret patterns. NEVER prints a secret value.
  history    scan the whole git history (all branches) for secret patterns and sensitive files. Never prints values.
  hygiene    .gitignore coverage, tracked sensitive files, file-permission hints, and unanchored `android/`, `ios/`,
             `build/` or `dist/` ignore rules that match source-like files (code that may be missing from builds)
  workflows  GitHub Actions checks: unpinned actions, broad permissions, pull_request_target, privileged triggers
             that fetch pull-request code, `${{ github.event.* }}` and inputs pasted into `run:` / `script:` blocks
  all        run all of the above

Evidence format is file:line (and commit id for history). A finding shows the rule name, a length and a short
SHA-256 fingerprint of the matched text (to de-duplicate and to confirm rotation) and never the text itself.

Examples
  python3 scan.py all  /path/to/project --out ./security-audit-out
  python3 scan.py secrets /path/to/project
  python3 scan.py history /path/to/project --max-commits 5000

This script does NOT touch the network, does NOT modify the project and does NOT replace gitleaks / trufflehog /
semgrep. Use those when installed (see references/02-tooling.md); this is the fallback and a cross-check.
"""
import argparse, hashlib, json, os, re, subprocess, sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", ".nuxt", ".gradle", "Pods", "__pycache__",
             ".venv", "venv", "env", ".tox", "target", ".dart_tool", ".expo", ".idea", ".cache", "coverage",
             "DerivedData", ".terraform", "bower_components", "site-packages"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz", ".apk", ".aab",
            ".ipa", ".jar", ".class", ".so", ".dll", ".exe", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav",
            ".mov", ".lock", ".map", ".bin", ".onnx", ".pb", ".tflite", ".db", ".sqlite", ".wasm", ".dex", ".a", ".o"}
MAX_FILE = 1_500_000

# (rule id, regex, severity hint). Group "v" (or whole match) is the sensitive part and is never printed.
RULES = [
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), "critical"),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("aws-secret-key", re.compile(r"(?i)aws.{0,20}?(?:secret|sk).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]"), "critical"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("gcp-service-account", re.compile(r'"type"\s*:\s*"service_account"'), "critical"),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"), "critical"),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "critical"),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"), "high"),
    ("stripe-secret-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"), "critical"),
    ("stripe-test-key", re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{16,}\b"), "low"),
    ("twilio-key", re.compile(r"\bSK[0-9a-f]{32}\b"), "medium"),
    ("sendgrid-key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), "high"),
    ("openai-key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}\b"), "high"),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "high"),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "high"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "medium"),
    ("url-with-credentials", re.compile(r"\b[a-z][a-z0-9+.\-]{2,}://[^\s/:@'\"<>]{1,64}:([^\s/@'\"<>]{3,})@[^\s'\"<>]+"), "high"),
    ("env-assignment", re.compile(
        r"(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)[A-Z0-9_]*"
        r"\s*=\s*['\"]?([^\s'\"#]{12,})['\"]?\s*(?:#.*)?$"), "medium"),
    ("generic-assignment", re.compile(
        r"(?i)\b[\w.\-]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|private[_\-]?key|client[_\-]?secret)[\w.\-]*"
        r"\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"), "medium"),
]
PLACEHOLDER = re.compile(r"(?i)^(?:x{3,}|\*{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%[sd]|changeme|change[_\-]me|your[_\-].*|example.*|dummy.*|test.*|"
                         r"placeholder.*|todo.*|process\.env.*|null|none|undefined|password|secret|token|abc123.*|1234.*|\.\.\.+)$")
SENSITIVE_FILES = re.compile(r"(?i)(?:^|/)(?:\.env(?:\.[\w.\-]+)?|.*\.pem|.*\.p12|.*\.pfx|.*\.jks|.*\.keystore|id_rsa|id_ed25519|id_ecdsa|"
                             r".*\.ppk|.*\.kdbx|credentials\.json|service[-_]?account.*\.json|.*-sa-key.*\.json|google-services\.json|"
                             r"GoogleService-Info\.plist|\.npmrc|\.pypirc|\.netrc|\.htpasswd|terraform\.tfstate(?:\.backup)?|.*\.tfvars|"
                             r"secrets?\.(?:ya?ml|json|toml)|.*\.sql|.*\.dump|.*\.bak|.*\.sqlite3?|.*\.db)$")
EXAMPLE_ENV = re.compile(r"(?i)(?:\.example|\.sample|\.template|\.dist)$")
GITIGNORE_WANT = [".env", "*.pem", "*.key", "*.p12", "*.jks", "*.keystore", "node_modules", "*.log", "*.sqlite", "*.db",
                  "*.tfstate", "*.tfvars"]
# Folders usually ignored as build output; an unanchored rule for one also hides same-named source folders deeper down.
BUILD_DIRS = {"android", "ios", "build", "dist"}
SOURCE_EXT = {".kt", ".kts", ".java", ".swift", ".m", ".mm", ".c", ".cc", ".cpp", ".h", ".hpp", ".ts", ".tsx", ".jsx",
              ".dart", ".rs", ".go", ".py", ".rb", ".cs", ".php"}
# Third-party or tool-written trees (compared in lower case): ignoring files there is expected.
VENDOR_DIRS = {"node_modules", "vendor", "pods", ".gradle", ".cxx", ".venv", "venv", "site-packages",
               "bower_components", "deriveddata", ".dart_tool", ".expo", ".next", "__pycache__"}
GENERATED_IN_BUILD = {"generated", "intermediates", "outputs", "tmp"}  # directly below a `build` folder


def fp(text):
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:8]


def is_placeholder(v):
    return bool(PLACEHOLDER.match(v.strip()))


def entropy_ok(v):
    if len(set(v)) < 5:
        return False
    return True


def walk(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            p = Path(dp) / f
            if p.suffix.lower() in SKIP_EXT:
                continue
            try:
                if p.stat().st_size > MAX_FILE:
                    continue
            except OSError:
                continue
            yield p


def match_line(line):
    out = []
    for rid, rx, sev in RULES:
        for m in rx.finditer(line):
            val = m.group(1) if m.groups() and m.group(1) else m.group(0)
            if rid in ("generic-assignment", "url-with-credentials", "env-assignment") and (is_placeholder(val) or not entropy_ok(val)):
                continue
            out.append({"rule": rid, "severity": sev, "length": len(val), "fingerprint": fp(val)})
    return out


# The scanned project is untrusted: its git config must not be able to run anything while we read it.
# (core.fsmonitor and signature checks are commands taken from that config; diffs also pass --no-ext-diff and
# --no-textconv below.)
SAFE_GIT = ["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false"]


def git(root, *args, check=False):
    try:
        r = subprocess.run([*SAFE_GIT, "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=600)
        return r.stdout if r.returncode == 0 or not check else ""
    except Exception:
        return ""


def cmd_detect(root):
    markers = {
        "package.json": "Node/JS/TS", "tsconfig.json": "TypeScript", "app.json": "Expo/React Native (check)",
        "metro.config.js": "React Native", "pubspec.yaml": "Flutter/Dart", "build.gradle": "Android/Gradle",
        "build.gradle.kts": "Android/Gradle", "AndroidManifest.xml": "Android", "Info.plist": "iOS",
        "Podfile": "iOS CocoaPods", "Package.swift": "Swift", "requirements.txt": "Python", "pyproject.toml": "Python",
        "Pipfile": "Python", "manage.py": "Django", "go.mod": "Go", "Cargo.toml": "Rust", "pom.xml": "Java/Maven",
        "composer.json": "PHP", "Gemfile": "Ruby", "mix.exs": "Elixir", "*.csproj": ".NET", "Dockerfile": "Docker",
        "docker-compose.yml": "Docker Compose", "docker-compose.yaml": "Docker Compose", "main.tf": "Terraform",
        "serverless.yml": "Serverless", "template.yaml": "AWS SAM/CloudFormation", "Chart.yaml": "Helm",
        "kustomization.yaml": "Kubernetes", "tauri.conf.json": "Tauri", "electron-builder.yml": "Electron",
        "next.config.js": "Next.js", "nuxt.config.ts": "Nuxt", "vite.config.ts": "Vite", "wrangler.toml": "Cloudflare Workers",
        "firebase.json": "Firebase", "vercel.json": "Vercel", "netlify.toml": "Netlify", "Caddyfile": "Caddy",
        "nginx.conf": "nginx", "ansible.cfg": "Ansible", "Makefile": "Make",
    }
    found, entries = {}, []
    for p in walk(root):
        n = p.name
        for k, v in markers.items():
            if (k.startswith("*") and n.endswith(k[1:])) or n == k:
                found.setdefault(v, []).append(str(p.relative_to(root)).replace("\\", "/"))
        rel = str(p.relative_to(root)).replace("\\", "/")
        if rel.startswith(".github/workflows/"):
            found.setdefault("GitHub Actions", []).append(rel)
        if n.endswith((".service", ".timer")):
            found.setdefault("systemd units", []).append(rel)
        if n.endswith(".sh"):
            found.setdefault("shell scripts", []).append(rel)
        if n in ("server.ts", "server.js", "main.ts", "main.py", "app.py", "index.ts", "index.js", "App.tsx", "main.go"):
            entries.append(rel)
    pkgs = []
    for rel in found.get("Node/JS/TS", []):
        try:
            d = json.loads((Path(root) / rel).read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        deps = {**d.get("dependencies", {}), **d.get("devDependencies", {})}
        hints = [k for k in ("express", "hono", "fastify", "koa", "next", "react", "react-native", "expo", "electron",
                             "vue", "svelte", "@tauri-apps/api", "prisma", "mongoose", "sequelize", "knex", "ws",
                             "socket.io", "jsonwebtoken", "passport", "helmet", "cors", "multer", "openai",
                             "@anthropic-ai/sdk", "@google/genai", "@google-cloud/vertexai", "langchain") if k in deps]
        pkgs.append({"manifest": rel, "name": d.get("name"), "framework_hints": hints,
                     "scripts": sorted((d.get("scripts") or {}).keys())[:15]})
    return {"root": str(root), "markers": found, "entry_points": entries[:30], "node_packages": pkgs,
            "is_git_repo": (Path(root) / ".git").exists()}


def cmd_secrets(root):
    findings, scanned = [], 0
    for p in walk(root):
        rel = str(p.relative_to(root)).replace("\\", "/")
        try:
            text = p.read_text(encoding="utf-8", errors="strict")
        except Exception:
            continue
        scanned += 1
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:
                continue
            for hit in match_line(line):
                hit.update(file=rel, line=i)
                if EXAMPLE_ENV.search(rel):
                    hit["note"] = "example/template file"
                findings.append(hit)
    # whole-file rule: sensitive file names present in the working tree
    for p in walk(root):
        rel = str(p.relative_to(root)).replace("\\", "/")
        if SENSITIVE_FILES.search(rel) and not EXAMPLE_ENV.search(rel):
            findings.append({"rule": "sensitive-file-present", "severity": "info", "file": rel, "line": 0, "length": 0,
                             "fingerprint": "", "note": "check it is git-ignored and not shipped"})
    return {"files_scanned": scanned, "findings": findings}


def cmd_history(root, max_commits):
    if not (Path(root) / ".git").exists():
        return {"error": "not a git repository"}
    out = {"commits_scanned": 0, "findings": [], "sensitive_files_ever_added": []}
    names = git(root, "log", "--all", "--diff-filter=A", "--name-only", "--format=commit:%h", f"-n{max_commits}")
    cur = ""
    for ln in names.splitlines():
        if ln.startswith("commit:"):
            cur = ln[7:]
        elif ln and SENSITIVE_FILES.search(ln) and not EXAMPLE_ENV.search(ln):
            out["sensitive_files_ever_added"].append({"file": ln, "commit": cur})
    cmd = [*SAFE_GIT, "-C", str(root), "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--format=commit:%h", f"-n{max_commits}"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                                errors="replace")
    except Exception as e:
        return {"error": str(e)}
    commit, path, seen = "", "", set()
    for line in proc.stdout:
        if line.startswith("commit:"):
            commit = line[7:].strip()
            out["commits_scanned"] += 1
        elif line.startswith("+++ b/"):
            path = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++") and len(line) < 4000:
            if Path(path).suffix.lower() in SKIP_EXT or any(part in SKIP_DIRS for part in Path(path).parts):
                continue
            for hit in match_line(line[1:]):
                key = (hit["rule"], hit["fingerprint"], path)
                if key in seen:
                    continue
                seen.add(key)
                hit.update(file=path, commit=commit)
                out["findings"].append(hit)
    proc.wait()
    return out


def git_z(root, *args, data=None):
    """NUL-separated output of a git command as a list of byte strings, or None if git failed."""
    try:
        r = subprocess.run([*SAFE_GIT, "-C", str(root), *args], input=data,
                           capture_output=True, timeout=600)
    except Exception:
        return None
    if r.returncode not in (0, 1):  # check-ignore exits 1 when nothing matches
        return None
    return r.stdout.split(b"\0")[:-1]


def unanchored_build_dir(pattern):
    """The build-folder name if an ignore pattern matches that name at any depth, otherwise None."""
    if pattern.startswith("!"):
        return None
    name = pattern.rstrip()
    anywhere = name.startswith("**/")
    while name.startswith("**/"):
        name = name[3:]
    if anywhere:
        name = re.sub(r"(?:/\*{1,2})+$", "", name)
    name = re.sub(r"\[([A-Za-z])([A-Za-z])\]",  # `[Bb]uild`
                  lambda m: m.group(1) if m.group(1).lower() == m.group(2).lower() else m.group(0), name)
    # a slash at the start or in the middle anchors the pattern (it then fails to equal a name below);
    # a trailing slash only means "folders"
    name = name.rstrip("/").lower()
    return name if name in BUILD_DIRS else None


def looks_like_hidden_source(path):
    parts = path.lower().split("/")
    dirs, name = parts[:-1], parts[-1]
    if os.path.splitext(name)[1] not in SOURCE_EXT or name.endswith(".d.ts"):
        return False
    if not BUILD_DIRS.intersection(dirs) or VENDOR_DIRS.intersection(dirs):
        return False
    return not any(a == "build" and b in GENERATED_IN_BUILD for a, b in zip(dirs, dirs[1:]))


def unanchored_ignore_rules(root):
    """(rules, error): unanchored build-folder rules in `.gitignore` files that match source-like files now.

    Git itself decides what matches (nested files, negations). Tracked files that match are included, because tools
    that apply ignore files can still leave them out. Only paths are reported; no file content is read.
    """
    failed = "unanchored ignore rules not checked: git failed here (not a git work tree?)"
    tracked_by_path = {}
    for which in ("--others", "--cached"):
        listed = git_z(root, "ls-files", "-z", which, "--ignored", "--exclude-standard")
        if listed is None:
            return [], failed
        for raw in listed:
            if looks_like_hidden_source(raw.decode("utf-8", "replace")):
                tracked_by_path[raw] = which == "--cached"
    if not tracked_by_path:
        return [], None
    fields = git_z(root, "check-ignore", "--no-index", "-v", "-z", "--stdin",
                   data=b"".join(p + b"\0" for p in tracked_by_path))
    if fields is None:
        return [], failed
    rules = {}
    for i in range(0, len(fields) - 3, 4):  # source, line number, pattern, path
        source, number, pattern = (x.decode("utf-8", "replace") for x in fields[i:i + 3])
        name = unanchored_build_dir(pattern)
        # skip the user's global excludes and .git/info/exclude: only .gitignore files travel with the project
        if not name or os.path.basename(source) != ".gitignore" or os.path.isabs(source):
            continue
        rule = rules.setdefault((source, int(number)), {
            "file": source, "line": int(number), "pattern": pattern, "severity": "medium", "matched_source_files": 0,
            "tracked": 0, "examples": [],
            "note": f"matches `{name}` at any depth; if only build output is meant, anchor it (for example `/{name}/`) "
                    "and check these files are committed and present in the shipped build"})
        rule["matched_source_files"] += 1
        rule["tracked"] += tracked_by_path.get(fields[i + 3], False)
        rule["examples"].append(fields[i + 3].decode("utf-8", "replace"))
    for rule in rules.values():
        rule["examples"] = sorted(rule["examples"])[:5]
    return [rules[k] for k in sorted(rules)], None


def cmd_hygiene(root):
    res = {"unanchored_ignore_rules": [], "gitignore": {"exists": False, "missing_patterns": []},
           "tracked_sensitive_files": [], "notes": []}
    res["unanchored_ignore_rules"], error = unanchored_ignore_rules(root)
    if error:
        res["notes"].append(error)
    gi = Path(root) / ".gitignore"
    if gi.exists():
        res["gitignore"]["exists"] = True
        txt = gi.read_text(encoding="utf-8", errors="replace")
        lines = {l.strip().lstrip("/").rstrip("/") for l in txt.splitlines() if l.strip() and not l.startswith("#")}
        for want in GITIGNORE_WANT:
            if not any(want == l or want.strip("*.") == l.strip("*.") or want in l for l in lines):
                res["gitignore"]["missing_patterns"].append(want)
    else:
        res["gitignore"]["missing_patterns"] = GITIGNORE_WANT
    tracked = git(root, "ls-files").splitlines()
    for f in tracked:
        if SENSITIVE_FILES.search(f) and not EXAMPLE_ENV.search(f):
            res["tracked_sensitive_files"].append(f)
    res["tracked_file_count"] = len(tracked)
    # nested .gitignore files count too
    res["nested_gitignores"] = [str(p.relative_to(root)).replace("\\", "/") for p in walk(root) if p.name == ".gitignore"
                                and p != gi]
    if os.name == "posix":
        for p in walk(root):
            if SENSITIVE_FILES.search(p.name) and (p.stat().st_mode & 0o077):
                res["notes"].append(f"{p.relative_to(root)} is readable by group/others")
    return res


USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
# `run:` is shell; `script:` is code too (actions/github-script, remote-ssh actions).
SCRIPT_KEY = re.compile(r"^(\s*(?:-\s+)?)(?:run|script)\s*:\s*(.*)$")
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}")
CONTEXT_REF = re.compile(r"(?<![\w.])(?:github\.event(?:\.[\w*\-]+|\[[^\]]*\])*|github\.head_ref|inputs\.[\w\-]+)")
# Event fields whose text an outsider can choose.
UNTRUSTED_FIELD = re.compile(r"\.(?:title|body|message|head_ref|head_branch|ref|label|name|email|page_name|default_branch|"
                             r"display_title)$")
SAFE_REF = re.compile(r"^github\.event\.(?:(?:[\w*\-]+\.)*(?:number|id|node_id|sha|head_sha|before|after|login)|action|"
                      r"(?:[\w*\-]+\.)*base\.(?:ref|label)|(?:repository|organization)\.[\w.\-]+)$")
PRIVILEGED_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment")
# Expressions or refs that resolve to code written by the pull-request author.
PR_HEAD = re.compile(r"github\.event\.pull_request\.(?:head\.(?:sha|ref|label|repo\.[\w.]+)|merge_commit_sha)|github\.head_ref|"
                     r"github\.event\.workflow_run\.(?:head_sha|head_branch|head_commit\.id|head_repository\.[\w.]+)|"
                     r"refs/pull/|(?<![\w/])pull/[^\s/]+/(?:head|merge)\b")
GIT_FETCHES = re.compile(r"\bgit\b.*\b(?:checkout|fetch|switch|merge|pull|clone|reset|cherry-pick|worktree)\b")


def strip_comment(line):
    """Drop a YAML comment (a `#` at the start or after a space, outside quotes)."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"" and (i == 0 or line[i - 1] in " \t:[{,-"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def script_lines(lines):
    """{line number: text} for every `run:` / `script:` value, including multi-line block scalars."""
    found, i = {}, 0
    while i < len(lines):
        m = SCRIPT_KEY.match(lines[i])
        i += 1
        if not m:
            continue
        column, value = len(m.group(1)), m.group(2).strip()
        if not strip_comment(value).strip():
            # `run:` followed by a mapping is a job or `defaults.run`, not a script.
            following = next((x for x in lines[i:] if x.strip()), "")
            if re.match(r"^\s*(?:-\s|[\w\-]+\s*:(?:\s|$))", following):
                continue
        elif not re.match(r"^[|>][+\-0-9]*\s*(?:#.*)?$", value):
            found[i] = value
        while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > column):
            found[i + 1] = lines[i]
            i += 1
    return found


def expression_findings(text):
    """(rule, severity, reference) for risky `${{ }}` expressions in one line of script."""
    for expr in EXPRESSION.findall(text):
        bare = re.sub(r"'[^']*'", "''", expr).strip()
        boolean = re.match(r"^!?\s*(?:contains|startsWith|endsWith)\s*\(", bare) or re.search(r"[=!]=", bare)
        if boolean and "||" not in bare and "&&" not in bare:
            continue  # evaluates to true/false, nothing to inject
        if re.search(r"(?i)toJSON\(\s*github\s*\)", bare):
            yield "script-injection", "high", "toJSON(github)"
        for ref in CONTEXT_REF.findall(bare):
            whole_event = re.search(r"(?i)toJSON\(\s*" + re.escape(ref) + r"\s*\)", bare) and not SAFE_REF.match(ref)
            if ref.startswith("inputs."):
                yield "input-expression-in-script", "low", ref
            elif ref.startswith(("github.event.inputs", "github.event.client_payload")):
                yield "input-expression-in-script", "medium", ref
            elif SAFE_REF.match(ref):
                continue
            elif ref == "github.head_ref" or whole_event or UNTRUSTED_FIELD.search(ref):
                yield "script-injection", "high", ref
            else:
                yield "event-expression-in-script", "low", ref


def pwn_request_findings(lines, scripts):
    """Privileged triggers whose jobs check out or fetch pull-request code."""
    triggers, in_on = set(), False
    for ln in lines:
        code = strip_comment(ln).rstrip()
        m = re.match(r"""^(?:on|'on'|"on")\s*:(.*)$""", code)
        if m:
            in_on, code = True, m.group(1)
        elif in_on and code and not code[0].isspace() and not code.startswith("-"):
            in_on = False
        if in_on:
            triggers.update(t for t in re.findall(r"\w+", code) if t in PRIVILEGED_TRIGGERS)
    if not triggers:
        return
    severity = "critical" if "pull_request_target" in triggers else "high"
    # environment variables that carry the PR head, so `git checkout "$X"` and `ref: ${{ env.X }}` are caught
    carriers = set()
    for ln in lines:
        m = re.match(r"^\s*(\w+)\s*:\s*(.*)$", strip_comment(ln))
        if m and m.group(1) not in ("ref", "repository", "run", "script") and PR_HEAD.search(m.group(2)):
            carriers.add(m.group(1))
    via_env = re.compile(r"(?:\$\{?|env\.)(?:" + "|".join(map(re.escape, carriers)) + r")\b") if carriers else None
    for i, ln in enumerate(lines, 1):
        if i in scripts:
            code = scripts[i].strip()
            if code.startswith("#"):
                continue
            flat = EXPRESSION.sub(lambda m: m.group(0).replace(" ", ""), code)
            hit = re.search(r"\bgh\s+pr\s+checkout\b", flat) or (
                GIT_FETCHES.search(flat) and (PR_HEAD.search(EXPRESSION.sub(_keep_head, flat))
                                              or (via_env and via_env.search(flat))))
        else:
            m = re.search(r"(?:^|[\s{,])(?:ref|repository)\s*:\s*(.+)$", strip_comment(ln))
            hit = m and (PR_HEAD.search(m.group(1)) or (via_env and via_env.search(m.group(1))))
        if hit:
            yield {"line": i, "rule": "pwn-request", "severity": severity,
                   "note": f"{'/'.join(sorted(triggers))} job fetches pull-request code; it must never run it with "
                           "secrets or a write token"}


def _keep_head(match):
    """Keep a PR-head expression visible to PR_HEAD; replace any other expression by a placeholder."""
    return match.group(0) if PR_HEAD.search(match.group(0)) else "X"


def cmd_workflows(root):
    base = Path(root)
    wf = base / ".github" / "workflows"
    res = {"files": [], "findings": []}
    workflows = sorted(list(wf.glob("*.yml")) + list(wf.glob("*.yaml")))
    actions = sorted(list(base.glob(".github/actions/**/action.y*ml")) + list(base.glob("action.y*ml")))
    for p in workflows + actions:
        rel = str(p.relative_to(root)).replace("\\", "/")
        res["files"].append(rel)
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        scripts = script_lines(lines)
        has_perms = re.search(r"(?m)^permissions\s*:", text) is not None
        if p in workflows and not has_perms and not re.search(r"(?m)^\s{2,}permissions\s*:", text):
            res["findings"].append({"file": rel, "line": 1, "rule": "no-permissions-block", "severity": "medium",
                                    "note": "GITHUB_TOKEN gets the repo default; set least-privilege `permissions:`"})
        res["findings"].extend({"file": rel, **f} for f in pwn_request_findings(lines, scripts))
        for i, ln in enumerate(lines, 1):
            m = USES.match(ln)
            if m:
                ref = m.group(1)
                if ref.startswith("./") or ref.startswith("docker://"):
                    continue
                if "@" in ref and not re.search(r"@[0-9a-f]{40}$", ref):
                    third = not ref.split("/")[0] in ("actions",)
                    res["findings"].append({"file": rel, "line": i, "rule": "action-not-pinned-to-sha",
                                            "severity": "medium" if third else "low", "note": ref})
            if i not in scripts and re.search(r"\bpull_request_target\b", strip_comment(ln)):
                res["findings"].append({"file": rel, "line": i, "rule": "pull_request_target", "severity": "medium",
                                        "note": "runs with secrets; never check out or run PR code; review carefully"})
            for rule, severity, ref in dict.fromkeys(expression_findings(scripts.get(i, ""))):
                res["findings"].append({"file": rel, "line": i, "rule": rule, "severity": severity,
                                        "note": f"{ref} is pasted into the script; pass it via `env:` and quote it"})
            if re.search(r"(?i)\bcurl\b[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh", ln):
                res["findings"].append({"file": rel, "line": i, "rule": "curl-pipe-shell", "severity": "medium",
                                        "note": "unpinned remote script executed in CI"})
            if re.search(r"(?i)permissions\s*:\s*write-all", ln):
                res["findings"].append({"file": rel, "line": i, "rule": "write-all-permissions", "severity": "high",
                                        "note": ""})
            if re.search(r"(?i)\bsecrets\.[A-Z_]+\b", ln) and re.search(r"(?i)\becho\b|\bset-output\b", ln):
                res["findings"].append({"file": rel, "line": i, "rule": "secret-echoed", "severity": "high", "note": ""})
        if re.search(r"(?m)^\s*persist-credentials\s*:\s*true", text):
            res["findings"].append({"file": rel, "line": 1, "rule": "persist-credentials-true", "severity": "low", "note": ""})
    return res


def render_md(name, data):
    lines = [f"## {name}", ""]
    if isinstance(data, dict) and "findings" in data:
        by = {}
        for f in data["findings"]:
            by.setdefault(f["rule"], []).append(f)
        if not by:
            lines.append("No findings.")
        for rule, items in sorted(by.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"### {rule} ({len(items)})")
            for f in items[:40]:
                where = f.get("file", "") + (f":{f['line']}" if f.get("line") else "")
                extra = f" @{f['commit']}" if f.get("commit") else ""
                extra += f" len={f['length']} fp={f['fingerprint']}" if f.get("fingerprint") else ""
                extra += f" [{f['severity']}]"
                extra += f" {f['note']}" if f.get("note") else ""
                lines.append(f"- `{where}`{extra}")
            if len(items) > 40:
                lines.append(f"- … {len(items) - 40} more")
        for k in ("sensitive_files_ever_added",):
            if data.get(k):
                lines += ["", "### Sensitive file names ever added to git history"]
                lines += [f"- `{x['file']}` (commit {x['commit']})" for x in data[k][:60]]
    else:
        lines.append("```json\n" + json.dumps(data, indent=2)[:6000] + "\n```")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["detect", "secrets", "history", "hygiene", "workflows", "all"])
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--max-commits", type=int, default=20000)
    ap.add_argument("--out", help="folder for scan.md and scan.json (default: print to stdout)")
    a = ap.parse_args()
    root = Path(a.path).resolve()
    if not root.is_dir():
        sys.exit(f"not a folder: {root}")
    steps = {"detect": lambda: cmd_detect(root), "secrets": lambda: cmd_secrets(root),
             "history": lambda: cmd_history(root, a.max_commits), "hygiene": lambda: cmd_hygiene(root),
             "workflows": lambda: cmd_workflows(root)}
    todo = list(steps) if a.cmd == "all" else [a.cmd]
    results = {k: steps[k]() for k in todo}
    md = f"# security-audit scan: {root.name}\n\n(No secret values are printed. `fp` is a short SHA-256 fingerprint.)\n\n"
    md += "\n".join(render_md(k, v) for k, v in results.items())
    if a.out:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "scan.md").write_text(md, encoding="utf-8")
        (out / "scan.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"wrote {out / 'scan.md'} and {out / 'scan.json'}")
    else:
        print(md)


if __name__ == "__main__":
    main()
