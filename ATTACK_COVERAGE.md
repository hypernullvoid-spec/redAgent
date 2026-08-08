# RedBlueAI Safeguard — Attack Coverage

**What attacks this agent can perform, honestly.** This document maps the agent's
real, implemented capabilities against the RedBlue Comprehensive Red Team
Playbook (27 categories, ~140 techniques) and standard attack taxonomies.

> Last updated for the tree at branch `phase1-foundation`. Runnable tools and the
> `audit-show` activity log reflect commit `41a1542`.

---

## 0. Operating principles (read first)

The agent is a **safety‑gated adversary‑emulation / breach‑and‑attack‑simulation
engine**, not an exploitation framework. Every capability is bounded by:

- **Authorized targets only** — every action is checked against the ROE
  allowlist by a fail‑closed scope guard; out‑of‑scope → hard block + audit.
- **Non‑destructive by default** — the only shipped profile forbids data
  modification/exfiltration, denial‑of‑service, and persistence. The
  `destructive` tool class is **not loadable**.
- **Detection / validation, not full exploitation** — it proves the *signal* of a
  weakness (e.g. confirms a reflected XSS), it does not weaponize it (no data
  dump, no shell, no lateral movement).
- **Human approval** gates any `active‑validate` step; **rate limits**, a **kill
  switch**, and an **immutable hash‑chained audit log** wrap everything.

So "attacks it can perform" = **non‑destructive detection + gated, safe
validation**. Anything requiring destruction, exfiltration, or persistence is
intentionally out of scope.

---

## 1. Tool inventory (15 runnable adapters)

| Tool | Safety class | Domain |
|------|--------------|--------|
| `nmap` | active‑recon | Network port/service discovery |
| `httpx` | active‑recon | Web host probing / fingerprint |
| `whatweb` | active‑recon | Web technology fingerprint |
| `gobuster` | active‑recon | Content / endpoint discovery |
| `nuclei` | active‑recon | Templated vuln detection (safe templates only) |
| `nikto` | active‑recon | Web server misconfig / dangerous files |
| `sslyze` | active‑recon | Deep TLS/crypto analysis |
| `wafw00f` | active‑recon | WAF fingerprinting |
| `dalfox` | active‑validate (gated) | Reflected‑XSS confirmation |
| `sqlmap` | active‑validate (gated) | SQLi detection‑only (no dump/shell) |
| `semgrep` | passive | SAST (source code) |
| `gitleaks` | passive | Secret detection in source |
| `checkov` | passive | IaC misconfiguration |
| `trivy` | active‑recon | Container/image/IaC vulns + secrets |
| `prowler` | active‑recon | Cloud (AWS/Azure/GCP) misconfig & IAM (read‑only) |

Operating modes: **black‑box** (URL/IP), **gray‑box** (read‑only cloud/k8s creds),
**white‑box** (source, IaC, CI/CD).

---

## 2. ✅ Attacks the agent CAN perform now (non‑destructive)

### Network & surface discovery
- **Port & service scanning / version detection** — `nmap`
- **Web host discovery & technology fingerprinting** — `httpx`, `whatweb`
- **Content / hidden‑endpoint discovery** — `gobuster`
- **WAF fingerprinting** — `wafw00f`

### Web application vulnerability detection
- **SQL injection — detection** — `nuclei`; confirmed **detection‑only** (no dump)
  via `sqlmap` (approval‑gated)
- **Cross‑site scripting (XSS) — detection & reflected confirmation** — `nuclei` +
  `dalfox` (approval‑gated)
- **Security misconfiguration** — `nuclei`, `nikto`
- **Missing security headers** — `nuclei`
- **Known‑CVE exposure** (public‑facing app / components) — `nuclei`, `trivy`
- **Exposed panels / files / API docs (e.g. Swagger), default logins** — `nuclei`,
  `nikto`

### TLS / cryptography (Crypto & PKI)
- **Deprecated protocols enabled** (SSLv2/3 → High, TLS 1.0/1.1 → Medium) — `sslyze`
- **Weak cipher suites** — `sslyze`, `nuclei`
- **Expired / revoked / mismatched certificates** — `nuclei`
- **Safe read‑only vuln checks**: Heartbleed (CVE‑2014‑0160), OpenSSL CCS,
  ROBOT — `sslyze`

### Secrets, exposure & supply chain
- **Hardcoded secrets / API keys / tokens** in source — `gitleaks`, `trivy`
- **Exposed secrets / API keys** on the web surface — `nuclei`
- **Vulnerable dependencies** (SCA) — `trivy`, `semgrep`

### Cloud, container & IaC (gray/white‑box, read‑only)
- **Public storage buckets / blobs** — `prowler`
- **IAM policy misconfiguration & privilege‑escalation paths (detection)** — `prowler`
- **Container / image vulnerabilities & misconfig** — `trivy`
- **IaC misconfiguration** (Terraform/K8s/CloudFormation) — `checkov`, `trivy`

### Source‑code weaknesses (white‑box)
- **SAST** — injection, unsafe patterns, weak crypto usage — `semgrep`

---

## 2b. 🟣 Adversary emulation & detection validation (`safeguard emulate`)

A first‑class **breach‑and‑attack‑simulation** layer (`safeguard/emulation/`) that
emulates attacker TTPs the scanners don't cover — **not** to exploit them, but to
measure whether the Blue Team stack detects them and how fast (MTTD). Every
technique is ATT&CK‑mapped and runs through the same gates as any other action
(kill switch → scope → **named‑approver** → hash‑chained audit), then the
read‑only Detection Oracle scores a verdict + time‑to‑detect.

| Emulated TTP | ATT&CK | Gate | Expected detection |
|---|---|---|---|
| Port / service scanning | T1046 | active‑recon | SIEM/EDR alert |
| SSH brute force (bounded auth‑failure signal) | T1110.001 | approval | lockout/BLOCK |
| Web‑shell deployment (inert tagged marker) | T1505.003 | approval | FIM/WAF alert |
| Reverse shell (short‑lived canary egress) | T1059.004 | approval | egress/EDR BLOCK |
| Credential dumping (benign store‑access probe) | T1003 | approval | EDR alert |
| Privilege escalation (benign elevation telemetry) | T1068 | approval | EDR alert |
| Persistence — cron (tagged entry, auto‑reverted) | T1053.003 | approval | FIM/config alert |
| Data exfiltration (pre‑registered canary token) | T1041 | approval | DLP/egress BLOCK |

**Non‑destructive by construction.** Signal generation goes through an injectable
`SignalEmitter` whose default (`NullEmitter`) emits **nothing** — so an
unconfigured run honestly reports `MISSED`/`UNTESTED`, never a fabricated
detection. A deployment wires a real emitter that runs *benign atomic tests* on an
authorized host (an auth‑failure burst, a canary‑token egress, an inert
cron create/revert) to actually exercise detections. The `ProfileGuard`
destructive‑token denylist still sits over anything an emitter would run: no shell,
no dump, no real persistence, no real data leaves.

**Outputs:** `emulation_report.md`/`.json` — ATT&CK coverage, per‑technique/per‑tactic
**MTTD**, and **detection‑rule validation** (observed vs. expected verdict →
PASS/FAIL/UNTESTED). FAILs feed the existing Detect (rule candidates) and Act
(playbooks/tickets) handoff. Run: `safeguard emulate --roe <roe> [--techniques …]
[--approve <named‑approver>] [--list]`.

## 3. 🟡 Partial / context‑limited

Detected only when the signal is reflected in a template, or limited without
active exploitation / auth context:

- **SSRF, XXE, CSRF** — `nuclei` templates (limited; OAST/interactsh disabled on
  isolated networks)
- **GraphQL introspection, excessive data exposure, API key leakage** — `nuclei`
- **Auth / session weaknesses** — default‑login & exposed‑auth detection only
- **Cloud metadata SSRF (IMDS)** — needs a reachable SSRF sink
- **Kubernetes RBAC / API exposure, CI/CD misconfig** — `checkov`, `trivy`, `nuclei`
- **TLS downgrade / key‑management** — detection of deprecated TLS + exposed keys

---

## 4. ❌ NOT performed — by design (non‑destructive / ethical)

These are deliberately excluded (the `destructive` class is not loadable):

- **Any denial‑of‑service / DDoS** (volumetric, app‑layer, algorithmic)
- **Credential brute‑force / stuffing / password spraying**
- **Active Directory attacks** — Kerberoasting, AS‑REP, pass‑the‑hash/ticket,
  golden/silver tickets
- **Network manipulation** — ARP/DNS spoofing, on‑path (MITM), VLAN hopping,
  IDS/IPS evasion
- **Endpoint post‑exploitation** — C2, lateral movement, persistence, malware,
  EDR/AV evasion, data staging/exfiltration
- **Full exploitation** of any detected issue — data dump, shell, container
  escape execution, privilege‑escalation *execution*

> The agent *measures* whether the Blue Team stack would detect such activity
> (the Detection Oracle), but it does not *perform* the destructive action.
> As of the emulation layer (§2b), several of these — reverse shell, credential
> dumping, persistence, exfiltration, SSH brute force, privilege escalation — are
> now **emulated for detection validation** (safe signal + gated + audited), still
> without performing the destructive act.

---

## 5. ❌ NOT performed — not implemented

- **All AI‑agent attacks (Playbook Part I, ~64 techniques)** — prompt injection,
  jailbreaks, system‑prompt extraction, MCP‑protocol abuse, memory/RAG poisoning,
  agent‑to‑agent, governance, payments, benchmark tampering.
  *The agent has defensive injection‑hardening on its own planner, but no
  offensive tooling to test a target LLM/agent.* Closing this needs a dedicated
  module (e.g. Garak / PyRIT / Promptfoo adapters).
- **Social engineering & physical** (phishing, vishing, badge cloning, tailgating)
- **Wireless** (evil twin, WPA handshake capture, BLE/RFID/NFC)
- **Mobile app** (beyond SAST on provided source)
- **IoT / OT / ICS** (Modbus/DNP3/BACnet, firmware extraction)

---

## 6. Mapping to the RedBlue Comprehensive Playbook (27 categories)

Legend: ✅ meaningful non‑destructive coverage · 🟡 partial · ❌ none

### Part I — AI‑agent attacks (~64 techniques)
| Category | Status |
|----------|--------|
| Prompt Injection, Jailbreaks, System‑Prompt Extraction | ❌ |
| Tool Attacks, MCP Protocol, Memory, RAG & Context | ❌ |
| Agent‑to‑Agent, Governance, Payments, Benchmark | ❌ |
| Enterprise (OAuth/Slack/GitHub/Cloud IAM), Data Exfiltration, DoS, Supply Chain | 🟡 (only cloud‑IAM misconfig & secret/dep detection via prowler/gitleaks/trivy) |

**AI‑agent offensive coverage today: effectively 0** — this is the biggest gap
versus the playbook's primary focus.

### Part II — Traditional cybersecurity (~72 techniques)
| Category | Status | Via |
|----------|--------|-----|
| Network & Infrastructure | 🟡 | port/service scan (nmap); MITM/spoofing/evasion ❌ (destructive) |
| Web Application (OWASP Top 10) | ✅/🟡 | SQLi/XSS/misconfig detection; IDOR/business‑logic ❌ |
| API Security | 🟡 | key leakage, exposure, GraphQL introspection |
| Identity / AD | ❌ | brute‑force & AD attacks excluded by design |
| Cloud & Container | ✅ | prowler / trivy / checkov (read‑only detection) |
| Cryptography & PKI | ✅ | sslyze + nuclei (protocols, ciphers, certs, Heartbleed/CCS/ROBOT) |
| Social/Physical, Wireless, Mobile, IoT/OT | ❌ | not implemented |
| Endpoint / Post‑Exploitation | ❌ | destructive; excluded |
| Availability / DoS | ❌ | excluded by design |

**Rough tally:** ~12 techniques performed fully + ~12 partially ≈ **~24 of ~140
(~17%)**, all non‑destructive, all in Part II.

---

## 7. Vulnerability classes the agent finds

TLS/crypto weaknesses (deprecated protocols, weak ciphers, bad certs, Heartbleed/
CCS/ROBOT) · missing security headers · injectable inputs (SQLi/XSS signals) ·
exposed secrets, API keys, panels & API docs · known CVEs on public‑facing
components · vulnerable dependencies · cloud IAM/storage misconfiguration ·
container & IaC misconfiguration · hardcoded secrets & unsafe code patterns in
source.

---

## 8. How to run it & where the evidence goes

```bash
# One phase (recon):
safeguard run   --roe config/roe.yaml --phase recon --plan nmap,httpx,whatweb
# Full engagement (recon -> scan -> correlate -> report):
safeguard engage --roe config/roe.yaml --settings settings.yaml
# Full human-readable activity log (every action + findings):
safeguard audit-show   --roe config/roe.yaml --runs-dir runs
# Verify the tamper-evident audit chain:
safeguard audit-verify --roe config/roe.yaml --runs-dir runs
```

Per‑engagement evidence is written to `runs/<engagement-id>/`:
- `audit.log.jsonl` — immutable, hash‑chained record of every action
- `report/technical_report.md`, `report.json`, `executive_summary.md`,
  `detection_gap_report.md` — findings/vulnerabilities and the purple‑team gaps
- `evidence/` — raw tool output, content‑addressed

---

## 9. How to extend coverage (non‑destructive)

The pluggable adapter framework makes new safe scanners easy to add:
- **AI‑agent testing (closes the Part I gap):** wrap **Garak**, **Microsoft
  PyRIT**, **Promptfoo** as adapters to test prompt injection / jailbreaks /
  RAG poisoning against a target LLM.
- **More web/TLS/cloud:** `sslscan`/`testssl`, `ffuf`/`arjun`, ZAP baseline,
  `scoutsuite`/`cloudsploit`, `dnsx`/`subfinder`.
- Active exploitation (data dump, AD, lateral movement) should remain **out of
  scope** for the non‑destructive profile and only ever behind stronger
  authorization + an independent security review.
