# Infrastructure, servers, containers, IaC and cloud

Maps to: CIS Benchmarks, OWASP A05, CWE-250/732/276/1188, cloud provider best practices. Read config files, scripts
and runbooks; do **not** log in to servers, scan or probe hosts unless the owner authorised exactly that.
Operational documents (OPERATIONS.md, runbooks, deploy scripts) are evidence of the intended setup; what is actually
running is "not verified" unless the owner gives read-only access.

## Servers (Linux/Windows) and reverse proxies

- **Access:** SSH key-only (`PasswordAuthentication no`, `PermitRootLogin no`/`prohibit-password`), no shared accounts, sudo least-privilege, 2FA on provider console, fail2ban/rate limits, non-default exposure of management ports, root passwords not shared or stored in docs/chat (owner action: rotate if exposed). Jump host/VPN (Tailscale, WireGuard) for admin ports.
- **Network exposure:** firewall default-deny inbound; only 80/443 (and SSH from known IPs) public; app, database, Redis, queue bound to `127.0.0.1`/private network (check `listen`/`bind` addresses in code and configs; `0.0.0.0:5432` is a finding); cloud security groups mirror it; origin only reachable via CDN where the CDN is a security control.
- **Service accounts and permissions:** each service runs as its own unprivileged user; config/secret files `0600`/`0640` owned by that user; code directories not writable by the service user (so an RCE cannot persist), data directory writable; systemd hardening (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=`, `CapabilityBoundingSet=`, `MemoryMax`, `RestrictAddressFamilies`); no `chmod 777`; umask.
- **Reverse proxy (Caddy/nginx/Apache):** TLS settings, HSTS, header hygiene, request body and timeout limits, `X-Forwarded-*` handling, no default welcome/status pages, no directory listing, admin interfaces not published, separate vhosts isolate the app from other sites on the same host, websocket upgrade paths restricted, access/error logs without secrets, log rotation. Shared hosts: a compromise of another site on the same server is a path to this one: note blast radius.
- **Cloudflare/CDN:** proxied (orange cloud) for origin protection; SSL mode "Full (strict)", origin certificate/mTLS (Authenticated Origin Pulls); WAF/rate rules; bot fight mode; cache rules do not cache private responses; page rules do not bypass security; real-IP restoration (`CF-Connecting-IP`) only from Cloudflare ranges; DNSSEC; account 2FA; API tokens scoped. Timeouts (e.g. 100 s) affect long-lived requests.
- **OS patching and exposure:** unattended security upgrades, supported OS release, kernel; time sync; unused services disabled; Docker daemon socket not exposed.
- **Backups:** encrypted, off-host copy (same-disk backups die with the disk), access-restricted (`0600`), tested restores, retention matches privacy promises (16), backups of secrets handled; backup scripts do not embed credentials in command lines (visible in `ps`).
- **Monitoring and alerting:** uptime, disk, auth failures, 5xx, certificate expiry, backup success; who gets paged.
- **Deploy scripts (bash, rsync, ssh):** no `StrictHostKeyChecking=no`; host key pinned; quoting and `set -euo pipefail`; no secrets in arguments/history; permissions set explicitly after upload (`chown`/`chmod`); idempotent; rollback path; runs tests before deploy; does not clobber server-only files (`.env`, `data/`) via `rsync --delete`; uses a deploy user, not root.
- **Database:** not exposed publicly; app uses a least-privilege DB user (not superuser); file-based DBs (SQLite) have restrictive file mode and WAL files included in backups; migrations reviewed (append-only); connection strings secret; TLS to remote DBs.
- **Secrets on the host:** location, permissions, who reads them, how rotated; `.env` not world-readable; no secrets in unit files (`Environment=` is visible via `systemctl show`; prefer `EnvironmentFile=` with 0600 or `LoadCredential=`).

## Docker and Kubernetes

- Base image: official, minimal, pinned by digest, rebuilt regularly; multi-stage builds; no secrets in layers/`ARG`/`ENV`/build context (`.dockerignore` covers `.git`, `.env`, keys).
- Run as non-root (`USER`), read-only root filesystem, drop capabilities, no `--privileged`, no `docker.sock` mounts, no host networking, no host path mounts of sensitive dirs, `no-new-privileges`, resource limits, healthchecks.
- Compose: ports bound to `127.0.0.1` where internal, no default credentials (`POSTGRES_PASSWORD=postgres`), secrets via secrets/env files not committed.
- Kubernetes: RBAC least-privilege, no `cluster-admin` for apps, service-account token automount off if unused, NetworkPolicies, Pod Security Standards (restricted), secrets encrypted at rest (not plain in manifests/Helm values), ingress TLS, image pull policy and signature verification, admission policies, no `hostPath`/`privileged`, namespaces separation, `readOnlyRootFilesystem`.

## Infrastructure as code (Terraform, CloudFormation, Pulumi, Bicep, Ansible)

- No secrets in `.tf`/`.tfvars`/state in git; state in encrypted remote backend with locking and restricted access (state contains secrets).
- Storage buckets private by default, block public access, encryption on, versioning, access logging; no `*` principals; IAM least privilege (no `Action: "*"`/`Resource: "*"`), no long-lived keys for CI (use OIDC), MFA, separate accounts/projects per environment.
- Security groups/firewalls: no `0.0.0.0/0` to SSH/RDP/DB; egress considered.
- Encryption: KMS/CMEK for data stores, TLS enforced (`ssl_enforcement`), logs enabled (CloudTrail/Audit Logs), public IPs justified, databases not public, snapshots not shared.
- Run checkov/tfsec/trivy config/kics when available; otherwise review the resources by hand against this list.

## Cloud accounts and managed services (read config; console checks = owner actions)

- **IAM:** service accounts per workload, minimal roles (e.g. only "Vertex AI User" for model calls), no owner/editor roles on app identities, no downloaded long-lived JSON keys (prefer workload identity/ADC; if a key file exists: store at `0600`, rotate, delete local copies, and never commit it), key age, unused keys, org policy to disable key creation.
- **Billing and abuse:** budgets with alerts, API quotas, per-API caps; alert on anomaly; separate project for dev.
- **AI platform:** data-use and retention settings, region, logging of prompts (Cloud Logging may store them), VPC-SC where needed.
- **Firebase/Supabase/BaaS:** security rules reviewed, auth providers restricted, API keys restricted (package, referrer, API), App Check enabled.
- **DNS/email:** SPF/DKIM/DMARC, no dangling records, registrar lock, domain/account 2FA and recovery emails owned by the owner.
- **Third-party SaaS:** admin accounts with 2FA, OAuth apps and tokens reviewed, webhooks secret-signed.

## Review procedure

1. Collect: runbooks, deploy scripts, unit files, proxy configs, Dockerfiles, compose, IaC, backup scripts, firewall docs.
2. For each, walk the lists above; quote `file:line`.
3. Mark every claim in documentation as **documented / configured in code / verified live** and keep them separate.
4. Everything needing console or SSH access goes to an **owner checklist** ("please confirm X") and to "not verified".

## Fix and regression tests

Config changes as code in the repo (hardened unit files, proxy snippets, firewall scripts); a `deploy/verify.sh`
or CI job that checks file modes, listening ports and unit hardening on staging (`systemd-analyze security`, `ss -ltnp`,
`ufw status`); IaC scanner in CI; Docker lint in CI.
