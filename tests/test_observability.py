"""Observability: Prometheus rendering, JSON logging, /metrics endpoint."""

import json
import logging

import pytest

from safeguard.observability.logging import JsonFormatter, get_logger, log_event
from safeguard.observability.metrics import Metrics


# -- Prometheus rendering ----------------------------------------------------
def test_prometheus_sanitizes_names_and_quotes_labels():
    m = Metrics()
    m.incr("tool.proposed", 3, tool="nmap")     # dotted name -> underscore
    m.incr("tool.proposed", 1, tool="nikto")
    m.gauge("coverage.pct", 42.5)
    out = m.prometheus()
    # dotted names become valid prometheus names
    assert "# TYPE tool_proposed counter" in out
    assert 'tool_proposed{tool="nmap"} 3' in out
    assert 'tool_proposed{tool="nikto"} 1' in out
    # gauge rendered with its own TYPE
    assert "# TYPE coverage_pct gauge" in out
    assert "coverage_pct 42.5" in out
    # one TYPE line per family
    assert out.count("# TYPE tool_proposed counter") == 1


def test_prometheus_escapes_label_values():
    m = Metrics()
    m.incr("evt", 1, msg='a"b\\c')
    out = m.prometheus()
    assert r'msg="a\"b\\c"' in out


def test_prometheus_empty_registry():
    assert Metrics().prometheus() == ""


# -- JSON logging ------------------------------------------------------------
def test_json_formatter_emits_structured_fields():
    rec = logging.LogRecord("safeguard.test", logging.INFO, __file__, 1,
                            "engagement.start", None, None)
    rec.operator = "alice"
    rec.engagement_id = "e1"
    line = JsonFormatter().format(rec)
    data = json.loads(line)
    assert data["event"] == "engagement.start"
    assert data["operator"] == "alice" and data["engagement_id"] == "e1"
    assert data["level"] == "INFO"


def test_log_event_passes_fields(caplog):
    log = get_logger("test")
    with caplog.at_level(logging.INFO, logger="safeguard.test"):
        log_event(log, "kill.engaged", reason="operator halt")
    rec = caplog.records[-1]
    assert rec.getMessage() == "kill.engaged"
    assert rec.reason == "operator halt"


# -- /metrics endpoint -------------------------------------------------------
def test_metrics_endpoint_requires_auth_and_renders():
    pytest.importorskip("fastapi")
    import types

    from fastapi.testclient import TestClient

    from safeguard.api.auth import build_access_control
    from safeguard.api.control_plane import ControlPlane
    from safeguard.api.http import create_app
    from safeguard.safety.audit import AuditLog
    from safeguard.safety.killswitch import KillSwitch

    class _Orch:
        def __init__(self):
            self.engagement = types.SimpleNamespace(
                roe=types.SimpleNamespace(engagement_id="e"),
                audit=AuditLog("e"), kill_switch=KillSwitch())

    metrics = Metrics()
    metrics.incr("tool_result_total", 2, status="ok")
    auth, rbac = build_access_control(
        {"dave": {"role": "viewer", "token_env": "T"}}, {"T": "tok"})
    cp = ControlPlane(_Orch(), rbac, metrics=metrics)
    c = TestClient(create_app(cp, auth))

    assert c.get("/metrics").status_code == 401           # needs a token
    r = c.get("/metrics", headers={"Authorization": "Bearer tok"})
    assert r.status_code == 200
    assert "text/plain" in r.headers["content-type"]
    assert 'tool_result_total{status="ok"} 2' in r.text
