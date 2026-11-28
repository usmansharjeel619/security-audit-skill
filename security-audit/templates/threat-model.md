# Threat model: <project>

## 1. What it is

Type(s), stack, hosting, users and roles, size, data classes (personal, payment, health, children, credentials).

## 2. Diagram (text)

```
[Mobile app] --TLS--> [CDN/WAF] --> [reverse proxy] --> [API process] --> [DB / files]
                                                          |--> [AI provider]  (data sent: …)
                                                          |--> [email/SMS/push/payment]
[Developer] --> [git remote] --> [CI] --> [server / stores]
```

Trust boundaries (mark each `|`): internet | edge | app | data | third party | build.

## 3. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|

## 4. Attackers and capabilities

| Attacker | Capability | Goal |
|---|---|---|
| Anonymous internet user | | |
| Authenticated low-privilege user | | |
| User attacking another user | | |
| Abusive free user (cost) | | |
| Stolen/lost device | | |
| Compromised dependency / CI action | | |
| Insider / ex-employee | | |

## 5. Threats (STRIDE) ranked

| # | Component / flow | Threat | S/T/R/I/D/E | Likelihood | Impact | Existing control | Gap → finding ID |
|---|---|---|---|---|---|---|---|

## 6. Assumptions and out of scope

What is assumed true (for example "Cloudflare terminates TLS", "server OS is patched") and therefore listed in **Not verified**.

## 7. Audit order

Top five threats first; domains selected; tools available.
