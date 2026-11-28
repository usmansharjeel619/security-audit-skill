#!/usr/bin/env python3
"""security-audit helper: read-only, dependency-free (Python 3.9+, standard library only).

Subcommands
  detect     project types, stacks, manifests, entry points (start of every audit)
  secrets    scan the working tree for secret patterns. NEVER prints a secret value.
  history    scan the whole git history (all branches) for secret patterns and sensitive files. Never prints values.
  hygiene    .gitignore coverage, tracked sensitive files, file-permission hints
  workflows  GitHub Actions checks: unpinned actions, pull_request_target, broad permissions, script injection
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


def git(root, *args, check=False):
    try:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8",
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
    cmd = ["git", "-C", str(root), "log", "--all", "-p", "-U0", "--no-color", "--format=commit:%h", f"-n{max_commits}"]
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


def cmd_hygiene(root):
    res = {"gitignore": {"exists": False, "missing_patterns": []}, "tracked_sensitive_files": [], "notes": []}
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
def cmd_workflows(root):
    wf = Path(root) / ".github" / "workflows"
    res = {"files": [], "findings": []}
    if not wf.exists():
        return res
    for p in sorted(list(wf.glob("*.yml")) + list(wf.glob("*.yaml"))):
        rel = str(p.relative_to(root)).replace("\\", "/")
        res["files"].append(rel)
        text = p.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        has_perms = re.search(r"(?m)^permissions\s*:", text) is not None
        if not has_perms and not re.search(r"(?m)^\s{2,}permissions\s*:", text):
            res["findings"].append({"file": rel, "line": 1, "rule": "no-permissions-block", "severity": "medium",
                                    "note": "GITHUB_TOKEN gets the repo default; set least-privilege `permissions:`"})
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
            if re.search(r"\bpull_request_target\b", ln):
                res["findings"].append({"file": rel, "line": i, "rule": "pull_request_target", "severity": "high",
                                        "note": "never check out or run PR code with secrets; review carefully"})
            if re.search(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|commits)[^}]*"
                         r"(?:title|body|message|name|ref|label|email)[^}]*\}\}", ln) and "run" in "".join(lines[max(0, i - 4):i]):
                res["findings"].append({"file": rel, "line": i, "rule": "script-injection-risk", "severity": "high",
                                        "note": "untrusted event text interpolated; pass via env var instead"})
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
