# RedBlueAI Safeguard — Build Handoff / Context

> Handoff written mid-Phase-5. Read this top-to-bottom before resuming.
> This is a **defensive / authorized** breach-and-attack-simulation (purple-team)
> platform: a safety-gated Red Team AI agent that emulates attacker TTPs against
> the org's *own authorized* estate, non-destructively, so the Blue Team can fix
> gaps. All offensive capability is gated (scope, approvals, non-destructive
> profile, kill switch, audit). Keep that framing.

## 1. Where the code lives / git state
- Repo: `/home/shivani/Desktop/redteamAgent`
- Branch: **`phase1-foundation`** (all work lands here; commit per phase).
- Main: `main`.
- Workflow chosen by user: **feature branch + one commit per phase**, user reviews.

### Commits so far (newest last)
```
a6af856 Phase 1: real sandboxed execution + build/CI foundation
68c4aef Phase 2: real CVE/EPSS/ATT&CK intelligence (sovereign mirror + sync)
8e57538 Phase 3: real Detection Oracle — read-only Wazuh telemetry backend
c071f14 Scan phase: derive web URLs from discovery so scanners actually find vulns
e484167 Phase 4: production LLM planner — injection hardening + authority guards
38a6278 Phase 5 (1/n): authenticated, RBAC-enforced HTTP control plane
752381a Phase 5 (2/n): durable Postgres state + deployment (compose/k8s)
cedb9d5 Phase 5 (3/n): Kubernetes pod-per-tool sandbox runner
0689776 Phase 5 (4/n): observability — Prometheus /metrics + structured JSON logs
23c6e7f Phase 5 (5/n): WAF Detection Oracle connector (ModSecurity/Coraza)
255fa75 Phase 5 (6/n): EDR Detection Oracle connector
1f0ca83 Phase 5 (7/n): HashiCorp Vault secret store
0b8333c Security review fix: approver denial -> 403 (was unhandled 500)
38d5738 LLM planner: live-model integration fixes + loop/termination guards
41a1542 Add non-destructive attacks (sslyze, wafw00f) + audit-show activity log
```

Runnable tool adapters now: nmap, httpx, whatweb, gobuster, nuclei, nikto,
**sslyze** (deep TLS), **wafw00f** (WAF fingerprint), dalfox, sqlmap, semgrep,
gitleaks, checkov, trivy, prowler. Full activity log: `safeguard audit-show
--roe <roe> --runs-dir <dir>` (renders every action + findings from the
hash-chained audit trail). Suite: 204 passing.

### Working tree
The Phase-5 deployment slice is **committed** (`752381a`) and validated live.
Working tree is clean except pre-existing untracked files intentionally left
out of that commit: `HANDOFF.md`, `RedBlue_AI_..._Playbook.docx`, and
`config/roe.juiceshop.yaml` (the lab ROE — still untracked from earlier phases;
it *is* baked into `deploy/k8s/configmap.yaml` and the agent image build context,
so nothing is broken, but decide whether to track it).

## 2. Honest project status (what's REAL vs stub)
Originally (before this work) the repo was a well-architected **scaffold** with most
"real" capability simulated. Now, made real and **validated live**:
- **P1 Sandbox**: `DockerSandboxRunner` — hardened, network-pinned, revocable
  containers. Validated: nmap/httpx/nuclei/nikto ran in containers vs Juice Shop.
- **P2 Intel**: real NVD 2.0 + EPSS + MITRE ATT&CK sync into SQLite mirror
  (`safeguard/intel/sync.py`, `safeguard intel-sync`). Live NVD pull verified.
- **P3 Detection Oracle** (the differentiator): real read-only Wazuh/OpenSearch
  connector (`safeguard/oracle/backends/`). Validated live vs OpenSearch:
  observe() -> DETECTED with time-to-detect.
- **Scan fix**: recon now derives `http(s)://host:port` URLs from discovery so
  scanners actually hit the service. Live Juice Shop run -> 6 real findings,
  risk-scored, full report bundle.
- **P4 LLM planner**: injection hardening (`safeguard/llm/sanitize.py`), authority
  validation (model can't name unregistered/destructive tools), numeric verifier.
  Validated live vs a local OpenAI-compatible mock server.
- **P5 slice 1 Control plane**: real auth (`safeguard/api/auth.py`) + FastAPI
  transport (`safeguard/api/http.py`) + `safeguard serve`. Validated live over a
  real uvicorn socket: 401/403/200 by role.

- **P5 slice 2 Deployment** (DONE, `752381a`): durable Postgres state
  (`safeguard/store/postgres.py` — checkpoints + approvals, psycopg v3) selected
  via a settings `state:` block (`safeguard/store/__init__.py` factories; DSN
  from env, fail-closed). docker-compose + raw K8s manifests under `deploy/`.
  Validated live: `serve` boots on Postgres, `init_schema` creates the tables,
  durability holds across fresh store instances, 401/200 by role over a socket.

- **P5 slice 3 K8s runner** (DONE, `cedb9d5`): `KubernetesSandboxRunner`
  (`safeguard/tools/k8s_runner.py`) — one hardened Pod per tool via the K8s API
  (injectable `K8sApi`; stdlib `InClusterK8sApi`). Selected on
  `sandbox.runtime: kubernetes`. Manifests in `deploy/k8s/tool-runner.yaml`
  (scoped Role/RoleBinding, no-perms tool SA, default-deny egress NetworkPolicy,
  gVisor RuntimeClass). Unit-tested with a fake API; **live in-cluster validation
  still pending** (needs kind/minikube — not installed here).

- **P5 slice 4 Observability** (DONE, `0689776`): `Metrics.prometheus()` text
  exposition; a shared Metrics registry threads Engagement -> SafetyPipeline
  (tool_proposed/denied/result, findings/assets counters); authenticated
  `GET /metrics` on the control plane; structured JSON logging
  (`safeguard/observability/logging.py`), configured by `safeguard serve`.

- **P5 slices 5-6 Oracle WAF + EDR** (DONE, `23c6e7f`, `255fa75`):
  `WafTelemetryBackend` (ModSecurity/Coraza) and `EdrTelemetryBackend` behind the
  routing seam. Both distinguish alerted (DETECTED) from blocked/contained
  (BLOCKED). Oracle now covers Wazuh (SIEM) + WAF + EDR; only PAM/DAM remain as
  honest MISSED gaps. Registered from `detection_oracle.{waf,edr}` config.

- **P5 slice 7 Vault** (DONE, `1f0ca83`): `safeguard/secrets/` — SecretProvider
  (env default + Vault KV v2/v1); `bootstrap_secrets()` injects Vault secrets into
  the env at startup (wired into `serve`), fail-closed. Live-proven vs a Vault
  dev container. Secrets can now come from Vault, not just plain env.

Tests: **195 passing** (186 + 9 secrets), ruff clean.
(Postgres durability tests skip without `SAFEGUARD_TEST_PG_DSN`.)

### Still NOT done (remaining Phase 5 + Phase 6)
- PAM/DAM Oracle connectors (Wazuh + WAF + EDR done; PAM/DAM still MISSED gaps).
- K8s runner **live validation** on kind/minikube, and a per-engagement
  NetworkPolicy controller (the shipped policy is DNS-only until ROE CIDRs added).
- OpenTelemetry tracing spans (metrics + JSON logs done; tracing is the remainder).
- Independent security review of guardrails; a real pilot vs an authorized estate.
- Remaining Oracle connectors: WAF (ModSecurity/Coraza), EDR, PAM, DAM
  (routing seam + Wazuh done; others return MISSED honestly).
- Independent security review of guardrails (mandatory for an offensive tool).
- Phase 6: continuous scheduling, baseline drift, trend/gap reporting.

## 3. Environment (IMPORTANT — ephemeral bits)
- Python **3.14** on host (`python3`). CI matrix is 3.11/3.12.
- **The venv is in a session scratchpad that gets CLEANED between sessions.**
  Recreate it:
  ```bash
  python3 -m venv .venv && . .venv/bin/activate
  pip install -e ".[dev]"                 # PyYAML + pytest
  pip install ruff==0.8.4                  # MUST match CI; newer ruff = false positives
  pip install fastapi uvicorn httpx "psycopg[binary]"   # for api + postgres tests
  ```
- **ruff MUST be pinned to 0.8.4.** Newer ruff (0.16.x) reports ~245 bogus errors.
  CI pins 0.8.4. Always lint with `ruff==0.8.4`.

### Docker state (may still be running)
- Network: `safeguard-egress` (`docker network create --internal safeguard-egress`).
- Images built: `safeguard/recon-runner:latest`, `safeguard/scan-runner:latest`.
- Containers (recreate if gone):
  - `safeguard-juice` — OWASP Juice Shop, on `safeguard-egress`, IP usually
    `172.18.0.2`. Lab target. `docker run -d --name safeguard-juice --network safeguard-egress bkimminich/juice-shop`
  - `safeguard-pg` — `postgres:16-alpine`, `-p 127.0.0.1:5433:5432`,
    `POSTGRES_PASSWORD=safeguard POSTGRES_DB=safeguard`.
    DSN: `postgresql://postgres:safeguard@127.0.0.1:5433/safeguard`
  - (`safeguard-os` OpenSearch was used for the P3 live test, then removed.)
- Lab ROE: `config/roe.juiceshop.yaml` (scope `172.18.0.2/32`). **Re-check the
  Juice Shop IP** (`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' safeguard-juice`) and update the ROE if it changed.

## 4. Key gotchas already discovered (don't rediscover these)
- **Python 3.14 + FastAPI + `from __future__ import annotations`**: handler params
  typed with a class imported *inside* the factory are misread as query params
  (422). Fix used: import `Request` at **module scope** (guarded) in
  `safeguard/api/http.py`. Kept body parsing manual (no Pydantic body models).
- **nuclei OOM silently -> "no-results"**: the adapter ignores exit codes, so a
  512MB container cap made nuclei return nothing. Fixed: default limits raised to
  2g/2cpu/1024pids, configurable via `sandbox.limits`. Per-tool timeout is
  `limits.tool_timeout_seconds` (example ships 900).
- **nuclei needs `-no-interactsh`** (egress network has no internet) and
  `-t /opt/nuclei-templates` (templates git-cloned into the image, not fetched at
  runtime; read-only rootfs + `HOME=/tmp`).
- **nikto not in Debian apt** -> installed from source w/ a wrapper in the image.
- **Tool release versions get pruned from GitHub**; verify a tag exists before
  pinning (trivy 0.57.1 was gone -> used 0.73.0; nuclei-templates v10.2.0).
- **Circular import** fixed in P4: `safeguard/graph/__init__.py` lazy-loads
  `build_engagement_graph` via `__getattr__`.
- The **scan-runner image is slim on purpose**: only nuclei/nikto/trivy/dalfox.
  semgrep/checkov/prowler belong in future `code-runner`/`cloud-runner` images
  (they caused a pip dependency-resolution stall).

## 5. Resume plan — next slice (finish the Oracle: WAF connector, recommended)
Observability is DONE. Recommended next: **finish the Detection Oracle** — it is
the product differentiator and Wazuh proved the pattern.
1. Add a WAF telemetry backend behind the routing seam
   (`safeguard/oracle/backends/`): ModSecurity/Coraza audit-log or WAF-alert
   source. Follow `wazuh.py` — subclass `HttpTelemetryBackend` (or a log-tailing
   backend), map blocks/alerts to `DetectionEvent` (set `blocked=True` when the
   WAF dropped the request; `WAFConnector.can_block` is already True).
2. Register it in `build_oracle_from_settings` (`oracle/factory.py`) from a
   `detection_oracle.waf` config block; keep it returning MISSED until enabled.
3. Tests with a fake transport (query construction + block/alert -> verdict), then
   an EDR backend the same way. Lint/test/commit as `Phase 5 (5/n)`.

Alternatives (any is a clean slice): Vault secret store (replace env tokens/DSN);
K8s-runner live validation on kind/minikube + per-engagement NetworkPolicy
controller; OTel tracing spans.

## 6. How to run / validate things
- Unit tests: `<venv>/python -m pytest -q` (from repo root).
- Lint: `<venv>/ruff check safeguard tests` (ruff==0.8.4).
- Live recon vs Juice Shop:
  `<venv>/python -m safeguard.cli run --roe config/roe.juiceshop.yaml --settings settings.example.yaml --phase recon --plan nmap,httpx,whatweb --runs-dir /tmp/runs`
- Full pipeline (recon->scan->correlate->report) with bounded nuclei:
  make a tools file where nuclei `default_flags` add `-tags misconfig,exposure,tech,cve,default-login`, then
  `... engage --roe config/roe.juiceshop.yaml --tools <thatfile> --settings settings.example.yaml --runs-dir /tmp/runs2`
  (Juice Shop findings are info/medium, so the planner won't park for approval.)
- Control plane:
  `export SAFEGUARD_TOKEN_ALICE=... SAFEGUARD_TOKEN_BOB=... SAFEGUARD_TOKEN_CAROL=... SAFEGUARD_TOKEN_DAVE=...`
  `<venv>/python -m safeguard.cli serve --roe config/roe.juiceshop.yaml --settings settings.example.yaml --port 8090`
  then `curl -H "Authorization: Bearer $SAFEGUARD_TOKEN_ALICE" http://127.0.0.1:8090/whoami`

## 7. Repo map (key modules)
- `safeguard/tools/runner.py` — DockerSandboxRunner, LocalSubprocessRunner, build_runner, DockerLimits.
- `safeguard/tools/adapters/` — per-tool adapters (nmap, nuclei, nikto, httpx, whatweb, ...).
- `safeguard/safety/` — pipeline (the choke point), scope_guard, approvals, rbac, killswitch, audit, profile, rate_limiter.
- `safeguard/graph/` — build.py (engagement graph), engine.py (LangGraph-shaped), state.py, checkpoint.py.
- `safeguard/recon/` (flow.py, web.py, assets.py), `safeguard/scan/`, `safeguard/validate/`.
- `safeguard/intel/` — nvd.py (mirror), sync.py, attack.py, enrich.py, risk.py, correlate.py.
- `safeguard/oracle/` — oracle.py, scorer.py, connectors.py, telemetry.py, models.py, factory.py, backends/{http,wazuh,routing}.py.
- `safeguard/llm/` — client.py, planner.py, sanitize.py, verifier.py.
- `safeguard/api/` — control_plane.py (core), auth.py, http.py (FastAPI).
- `safeguard/store/` — postgres.py (PostgresCheckpointer/ApprovalStore) +
  __init__.py (`build_checkpointer`/`build_approval_store` backend-selection seam).
- `deploy/` — docker-compose.yml, init.sql, README.md, k8s/ (raw manifests +
  gen_configmap.py). The deployment slice.
- `safeguard/cli.py` — commands: run, engage, serve, intel-sync, scope-check, audit-verify.
- `sandbox/` — Dockerfiles (recon-runner, scan-runner, agent) + README.
- Config: `roe.example.yaml`, `config/roe.juiceshop.yaml`, `tools.yaml`, `settings.example.yaml`.

## 8. Guardrails / ethos to preserve
- LLM proposes, deterministic code disposes; the model can NEVER widen authority.
- Non-destructive profile only; destructive class not loadable.
- Fail-closed (scope/window/approval default deny). Everything audited (hash-chained).
- Sovereign/offline-capable: stdlib HTTP, no foreign SDK in the default build;
  all data sources repointable to internal mirrors.
- Ground every number (numeric verifier); never let the LLM invent CVE/CVSS.
