# SAFEGUARD — Red-Team Operator Console (frontend)

A hacker-styled web console for the RedBlueAI Safeguard agent. You type the target
and an authorization attestation; it runs the **real** safety-gated engagement
(recon → scan → correlate → report) in docker sandboxes, streams the live audit
log, and presents results two ways:

- **EXEC BRIEF** — plain-English, business-focused summary for managers (written by
  the configured LLM, with a deterministic fallback) + severity tiles + a risk band.
- **ATTACK SURFACE** — the full technical findings table (severity, ATT&CK
  technique, affected asset, detecting tool, detection verdict, risk) + attack paths.

It is an **operator tool**: it can launch authorized scans, so it binds to
localhost and requires an authorization attestation the backend records in the ROE.

```
frontend/
  server/            # FastAPI bridge → calls the real safeguard engine
    engine.py        #   generates ROE/tools, runs the clean pipeline, tails audit
    server.py        #   JSON API + serves the built UI
  src/               # React + Vite app
    App.jsx
    components/       # Banner, StatusBar, TargetForm, PhaseStepper,
                      # LogTerminal, ExecutiveBrief, AttackSurface
    styles/theme.css  # green-phosphor CRT theme
```

## Prerequisites

Same host as the backend, with everything the CLI needs:
- Python venv with the project installed (`pip install -e ".[dev]"`, plus
  `fastapi uvicorn "psycopg[binary]"` etc. — see the repo `HANDOFF.md`).
- Docker running, with the sandbox images built
  (`safeguard/recon-runner`, `safeguard/scan-runner`, `safeguard/validate-runner`)
  and the egress network `safeguard-ext` (external) present.
- `.env` filled in at the repo root (LLM endpoint) — optional; the brief falls back
  to a template if the LLM is offline.
- Node 18+ / npm.

## Run it

**1 — Start the backend bridge** (from the repo root, venv active):

```bash
python -m frontend.server.server         # → http://127.0.0.1:8700
```

**2 — Frontend.** Two options:

- *Production (single port):* build once, and the bridge serves it:
  ```bash
  cd frontend && npm install && npm run build
  # then open http://127.0.0.1:8700
  ```
- *Development (hot reload):* run Vite alongside the bridge:
  ```bash
  cd frontend && npm install && npm run dev   # → http://localhost:5173
  ```
  Vite proxies `/api` to the bridge (override with `SAFEGUARD_API`).

## How it maps to the backend

- The form becomes a generated **ROE** (`runs_web/<id>/roe.yaml`): non-destructive
  profile, fail-closed scope. The resolved IP `/32` is authorized (toggle) so the
  scanners can reach recon-derived endpoints.
- The run uses the deterministic planner with the gated reasoning-probe **disabled**
  (`propose_probe=False`) — this avoids the orchestrator's park/resume path and
  produces a correct report every time.
- Live logs are the hash-chained **audit log**, tailed and split into the
  manager (`OPS`) and technical (`TECH`) channels.
- Artifacts land in `runs_web/<id>/` exactly like a CLI run (report bundle,
  evidence, `audit.log.jsonl`).

## Configuration

| Env var | Default | Purpose |
|---|---|---|
| `SAFEGUARD_WEB_HOST` | `127.0.0.1` | bridge bind host |
| `SAFEGUARD_WEB_PORT` | `8700` | bridge port |
| `SAFEGUARD_API` | `http://127.0.0.1:8700` | Vite dev proxy target |

## Scope / safety notes

- Only test assets you are authorized to test. The attestation is mandatory and
  recorded in the ROE `authorisation_ref`; the scope guard fails closed without it.
- The bridge does not add authentication — keep it on localhost, or put it behind
  the authenticated control plane (`safeguard serve`) before exposing it.
