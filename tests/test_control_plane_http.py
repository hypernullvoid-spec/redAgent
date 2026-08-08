"""End-to-end HTTP control-plane tests: authentication + RBAC over the wire.

Uses FastAPI's in-process TestClient against the REAL app, a real Authenticator/
RBAC, and the real ControlPlane over a lightweight fake orchestrator. Skipped if
the optional `api` extra (fastapi) isn't installed, so the core CI stays green.
"""

import types

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from safeguard.api.auth import build_access_control  # noqa: E402
from safeguard.api.control_plane import ControlPlane  # noqa: E402
from safeguard.api.http import create_app  # noqa: E402
from safeguard.safety.audit import AuditLog  # noqa: E402
from safeguard.safety.killswitch import KillSwitch  # noqa: E402

_OPS = {
    "alice": {"role": "admin", "token_env": "T_ALICE"},
    "bob": {"role": "operator", "token_env": "T_BOB"},
    "dave": {"role": "viewer", "token_env": "T_DAVE"},
}
_ENV = {"T_ALICE": "tok-alice", "T_BOB": "tok-bob", "T_DAVE": "tok-dave"}


class _Result:
    def __init__(self):
        self.status = "complete"
        self.node = "__end__"


class _FakeOrchestrator:
    """Minimal orchestrator surface the ControlPlane touches."""

    def __init__(self):
        audit = AuditLog("eng-http-test")
        self.engagement = types.SimpleNamespace(
            roe=types.SimpleNamespace(engagement_id="eng-http-test"),
            audit=audit,
            kill_switch=KillSwitch(),
        )
        self.ran = False
        self.killed = False

    def run(self):
        self.ran = True
        return _Result()

    def approve(self, request_id, *, approver, decision):
        self._last_approver = approver

    def resume(self):
        return _Result()


@pytest.fixture
def client():
    orch = _FakeOrchestrator()
    auth, rbac = build_access_control(_OPS, _ENV)
    cp = ControlPlane(orch, rbac)
    app = create_app(cp, auth)
    return TestClient(app), orch


def _h(token):
    return {"Authorization": f"Bearer {token}"}


def test_healthz_is_open(client):
    c, _ = client
    assert c.get("/healthz").status_code == 200


def test_start_requires_authentication(client):
    c, _ = client
    assert c.post("/engagements/e1/start").status_code == 401
    assert c.post("/engagements/e1/start", headers=_h("garbage")).status_code == 401


def test_viewer_forbidden_to_start_operator_allowed(client):
    c, orch = client
    # viewer (dave) may not start -> 403
    assert c.post("/engagements/e1/start", headers=_h("tok-dave")).status_code == 403
    assert orch.ran is False
    # operator (bob) may start -> 200
    r = c.post("/engagements/e1/start", headers=_h("tok-bob"))
    assert r.status_code == 200 and r.json()["status"] == "complete"
    assert orch.ran is True


def test_kill_role_gated(client):
    c, orch = client
    assert c.post("/kill", json={"reason": "x"}, headers=_h("tok-dave")).status_code == 403
    assert c.post("/kill", json={"reason": "halt"}, headers=_h("tok-alice")).status_code == 200
    assert orch.engagement.kill_switch.engaged is True


def test_viewer_can_query_audit(client):
    c, _ = client
    r = c.get("/audit", headers=_h("tok-dave"))
    assert r.status_code == 200 and "events" in r.json()


def test_whoami_reports_identity(client):
    c, _ = client
    r = c.get("/whoami", headers=_h("tok-alice"))
    assert r.status_code == 200
    assert r.json()["operator"] == "alice" and r.json()["role"] == "admin"


def test_approver_can_approve_operator_cannot(client):
    c, _ = client
    # bob is operator (no approve) -> 403
    assert c.post("/approvals/req1", json={"decision": "approved"},
                  headers=_h("tok-bob")).status_code == 403
    # alice is admin (approve allowed) -> 200
    assert c.post("/approvals/req1", json={"decision": "approved"},
                  headers=_h("tok-alice")).status_code == 200


def test_approve_role_but_not_named_roe_approver_is_403_not_500():
    """A user with the APPROVE role who is not a named ROE approver must get a
    clean 403 (the orchestrator raises PermissionError), never an unhandled 500."""
    class _RaisingOrch(_FakeOrchestrator):
        def approve(self, request_id, *, approver, decision):
            raise PermissionError(f"{approver!r} is not a named ROE approver")

    auth, rbac = build_access_control(_OPS, _ENV)
    app = create_app(ControlPlane(_RaisingOrch(), rbac), auth)
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/approvals/req1", json={"decision": "approved"}, headers=_h("tok-alice"))
    assert r.status_code == 403
