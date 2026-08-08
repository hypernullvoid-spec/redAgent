"""FastAPI transport for the control plane.

Thin HTTP surface over :class:`ControlPlane`. Every mutating route requires a
bearer token, which the auth dependency resolves to a :class:`Principal` before
RBAC (inside ControlPlane) decides whether the operator may act. The security
semantics live in the core; this module only maps HTTP to it and translates
failures to status codes:

* missing/invalid token        → 401 Unauthorized
* authenticated but not allowed → 403 Forbidden

FastAPI is an optional dependency (``pip install 'redblueai-safeguard[api]'``);
this module imports it lazily so the rest of the package works without it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from safeguard.api.auth import AuthError, Authenticator, Principal
from safeguard.safety.approvals import ApprovalDecision
from safeguard.safety.rbac import AccessDenied

# FastAPI is optional. Import Request at module scope (guarded) so that handler
# annotations — which `from __future__ import annotations` turns into strings —
# resolve against module globals; otherwise `request: Request` is misread as a
# query parameter. Principal is already module-scoped above.
try:  # pragma: no cover - import guard
    from fastapi import Request
except ModuleNotFoundError:  # pragma: no cover
    Request = None  # type: ignore

if TYPE_CHECKING:
    from safeguard.api.control_plane import ControlPlane


def create_app(control_plane: "ControlPlane", authenticator: Authenticator):
    """Build the FastAPI app. Raises a clear error if FastAPI isn't installed."""
    try:
        from fastapi import Depends, FastAPI, Header, HTTPException
    except ModuleNotFoundError as exc:  # pragma: no cover - import guard
        raise RuntimeError(
            "FastAPI is not installed; run "
            "`pip install 'redblueai-safeguard[api]'` to use the HTTP control plane"
        ) from exc

    async def _json_body(request: Request) -> dict:
        raw = await request.body()
        if not raw:
            return {}
        try:
            import json
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    app = FastAPI(title="RedBlueAI Safeguard — Control Plane", version="1.0")

    def principal(authorization: Optional[str] = Header(default=None)) -> Principal:
        token = Authenticator.bearer(authorization)
        try:
            return authenticator.authenticate(token)
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def _guard(fn):
        """Translate an authorization denial into 403 for any route handler.

        Covers both the RBAC role check (AccessDenied) and the named-ROE-approver
        check inside the orchestrator (PermissionError) — a user with the APPROVE
        role who is not a named approver must get a clean 403, not an unhandled
        500 that leaks an exception."""
        try:
            return fn()
        except (AccessDenied, PermissionError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    from fastapi import Response

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics(p: Principal = Depends(principal)):
        # Prometheus text exposition. Authenticated (any valid principal, e.g. a
        # dedicated viewer/scrape token) so operational data isn't world-readable.
        body = control_plane.metrics.prometheus()
        return Response(content=body, media_type="text/plain; version=0.0.4")

    @app.get("/whoami")
    def whoami(p: Principal = Depends(principal)):
        return {"operator": p.operator, "role": p.role.value,
                "token_id": p.token_id}

    @app.post("/engagements/{engagement_id}/start")
    def start(engagement_id: str, p: Principal = Depends(principal)):
        result = _guard(lambda: control_plane.start(p.operator))
        return {"status": result.status, "node": result.node,
                "engagement_id": engagement_id}

    @app.post("/approvals/{request_id}")
    async def approve(request_id: str, request: Request,
                      p: Principal = Depends(principal)):
        body = await _json_body(request)
        try:
            decision = ApprovalDecision(str(body.get("decision", "approved")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid decision") from exc
        result = _guard(
            lambda: control_plane.approve(p.operator, request_id, decision=decision))
        return {"status": result.status, "request_id": request_id}

    @app.post("/kill")
    async def kill(request: Request, p: Principal = Depends(principal)):
        body = await _json_body(request)
        reason = str(body.get("reason", "operator halt"))
        _guard(lambda: control_plane.kill(p.operator, reason=reason))
        return {"status": "killed", "reason": reason}

    @app.get("/audit")
    def audit(p: Principal = Depends(principal)):
        events = _guard(lambda: control_plane.audit_query(p.operator))
        return {"events": events, "count": len(events)}

    return app
