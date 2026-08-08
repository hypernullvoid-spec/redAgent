"""FastAPI bridge for the Safeguard red-team UI.

Serves the built React app and a small JSON API the UI calls to launch real,
safety-gated engagements and read their live logs + results. Bind to localhost by
default: this endpoint can trigger authorized scans, so it is an operator tool,
not a public service.

Run:
    python -m frontend.server.server            # from repo root
    # or:  cd frontend/server && python server.py
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

# Make the repo importable and use it as CWD so relative config paths (settings,
# config/intel/*, tools.yaml) and docker resolve exactly like the CLI does.
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
os.chdir(REPO_ROOT)

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402

from frontend.server.engine import EngineManager, SETTINGS_PATH  # noqa: E402

DIST = Path(__file__).resolve().parents[1] / "dist"

app = FastAPI(title="Safeguard Red-Team Console", docs_url="/api/docs")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"], allow_headers=["*"],
)
manager = EngineManager()


@app.get("/api/health")
def health() -> dict:
    from safeguard.config.loader import load_settings
    from safeguard.llm.client import LLMClient

    llm = {"configured": False, "model": None}
    try:
        settings = load_settings(str(SETTINGS_PATH))
        client = LLMClient.from_settings(settings)
        llm = {"configured": client.configured, "model": client.model}
    except Exception:
        pass
    return {
        "ok": True,
        "engine": "safeguard",
        "docker": shutil.which("docker") is not None,
        "llm": llm,
    }


@app.post("/api/engagements")
def create_engagement(body: dict) -> dict:
    target = (body.get("target") or "").strip()
    if not target:
        raise HTTPException(status_code=422, detail="target is required")
    if not (body.get("authorization") or "").strip():
        raise HTTPException(
            status_code=422,
            detail="authorization attestation is required (you must be authorized "
                   "to test this target)")
    params = {
        "target": target,
        "name": (body.get("name") or "").strip(),
        "owner": (body.get("owner") or "web-operator").strip(),
        "authorization": body.get("authorization", "").strip(),
        "mode": body.get("mode", "black_box"),
        "scan_profile": body.get("scan_profile", "standard"),
        "authorize_ip": bool(body.get("authorize_ip", True)),
        "ai_summary": bool(body.get("ai_summary", True)),
        "ai_probe": bool(body.get("ai_probe", True)),
    }
    run = manager.start(params)
    return {"id": run.id, "status": run.status}


@app.get("/api/engagements")
def list_engagements() -> dict:
    return {"engagements": manager.list_runs()}


@app.get("/api/engagements/{run_id}")
def get_engagement(run_id: str) -> JSONResponse:
    run = manager.get(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="unknown engagement")
    return JSONResponse(run.snapshot())


# --- serve the built UI (production). In dev, Vite serves on :5173. ---------
if DIST.is_dir():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(DIST / "index.html")

    @app.get("/{path:path}")
    def spa(path: str) -> FileResponse:
        candidate = DIST / path
        if candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(DIST / "index.html")  # SPA fallback


def main() -> None:
    import uvicorn
    host = os.environ.get("SAFEGUARD_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("SAFEGUARD_WEB_PORT", "8700"))
    print(f"Safeguard Red-Team Console → http://{host}:{port}")
    if not DIST.is_dir():
        print("(UI not built yet — run `npm run build` in frontend/, or use "
              "`npm run dev` for the Vite dev server on :5173)")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
