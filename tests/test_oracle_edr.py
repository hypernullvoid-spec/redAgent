"""Phase 5 (6/n) — EDR Oracle connector.

FakeTransport stands in for the EDR alert store. Covers the query, the fired-vs-
contained distinction (an EDR can act, so containment scores BLOCKED), the
factory, and a full observe() -> BLOCKED with ATT&CK-technique correlation.
"""

import json
from datetime import datetime, timedelta, timezone

from safeguard.config.models import Settings
from safeguard.oracle.backends.edr import EdrTelemetryBackend
from safeguard.oracle.factory import build_oracle_from_settings
from safeguard.oracle.models import Verdict

T0 = datetime(2026, 8, 6, 3, 0, tzinfo=timezone.utc)


class FakeTransport:
    def __init__(self, response, status=200):
        self.response = response
        self.status = status
        self.last = None

    def request(self, method, url, *, headers=None, body=None, timeout=30.0):
        self.last = {"url": url, "body": json.loads(body) if body else None}
        return self.status, json.dumps(self.response).encode()


def _hit(ts, *, action="detected", rule="Suspicious PowerShell", sev="high",
         technique="T1059"):
    return {"_source": {
        "@timestamp": ts.isoformat().replace("+00:00", "Z"),
        "host": {"ip": "172.18.0.2", "name": "web01"},
        "rule": {"name": rule},
        "event": {"severity": sev, "action": action},
        "threat": {"technique": {"id": technique}},
        "message": "powershell -enc ...",
    }}


def _resp(*hits):
    return {"hits": {"hits": list(hits)}}


def test_edr_query_filters_time_target_and_technique():
    tr = FakeTransport(_resp())
    EdrTelemetryBackend("https://logs:9200", transport=tr).query(
        "edr", "172.18.0.2", T0, T0 + timedelta(300), technique="T1059")
    filt = tr.last["body"]["query"]["bool"]["filter"]
    assert "/edr-alerts-*/_search" in tr.last["url"]
    assert filt[0]["range"]["@timestamp"]["gte"] == T0.isoformat()
    assert "172.18.0.2" in json.dumps(filt[1])
    assert any(f.get("term", {}).get("threat.technique.id") == "T1059"
               for f in filt)


def test_detected_only_vs_contained():
    tr = FakeTransport(_resp(_hit(T0 + timedelta(seconds=4), action="detected")))
    (e,) = EdrTelemetryBackend("https://logs:9200", transport=tr).query(
        "edr", "172.18.0.2", T0, T0 + timedelta(300))
    assert e.alerted is True and e.blocked is False
    assert e.rule_id == "Suspicious PowerShell" and e.severity == "high"

    tr2 = FakeTransport(_resp(_hit(T0 + timedelta(seconds=2), action="quarantined")))
    (e2,) = EdrTelemetryBackend("https://logs:9200", transport=tr2).query(
        "edr", "172.18.0.2", T0, T0 + timedelta(300))
    assert e2.blocked is True


def test_edr_only_answers_its_source():
    tr = FakeTransport(_resp(_hit(T0)))
    b = EdrTelemetryBackend("https://logs:9200", transport=tr)
    assert b.query("waf", "172.18.0.2", T0, T0 + timedelta(60)) == []
    assert tr.last is None


def _settings(raw):
    return Settings(llm_model="m", llm_base_url=None, llm_api_key_env="X", raw=raw)


def test_observe_edr_contained_is_blocked():
    tr = FakeTransport(_resp(_hit(T0 + timedelta(seconds=3), action="killed")))
    s = _settings({"detection_oracle": {
        "edr": {"enabled": True, "indexer_url": "https://logs:9200"},
        "correlation_window_seconds": 300}})
    oracle = build_oracle_from_settings(s, transport=tr)
    assert oracle.connectors[0].backend.configured_sources == ["edr"]
    result = oracle.observe(action_ref="scan", target="172.18.0.2",
                            technique="T1059", action_time=T0)
    assert result.verdict == Verdict.BLOCKED and result.ttd_seconds == 3.0
    missed = {p["source"] for p in result.per_source if p["verdict"] == "MISSED"}
    assert missed == {"wazuh", "waf", "pam", "dam"}
