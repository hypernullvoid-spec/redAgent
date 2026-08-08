"""Phase 3 — real Detection Oracle backends (Wazuh reference).

A FakeTransport stands in for a live Wazuh Indexer, so these are deterministic
and need no SIEM. They cover: the OpenSearch query the backend builds, alert →
DetectionEvent mapping, source routing, the settings factory, and a full
oracle.observe() producing a DETECTED verdict with a real time-to-detect.
"""

import json
from datetime import datetime, timedelta, timezone

from safeguard.config.models import Settings
from safeguard.oracle.backends.http import HttpTelemetryBackend
from safeguard.oracle.backends.routing import RoutingTelemetryBackend
from safeguard.oracle.backends.wazuh import WazuhTelemetryBackend
from safeguard.oracle.factory import build_oracle_from_settings
from safeguard.oracle.oracle import DetectionOracle
from safeguard.oracle.models import Verdict

T0 = datetime(2026, 8, 6, 3, 0, tzinfo=timezone.utc)


class FakeTransport:
    """Captures the request and returns a canned OpenSearch response."""

    def __init__(self, response: dict, status: int = 200):
        self.response = response
        self.status = status
        self.last = None

    def request(self, method, url, *, headers=None, body=None, timeout=30.0):
        self.last = {"method": method, "url": url, "headers": headers or {},
                     "body": json.loads(body) if body else None}
        return self.status, json.dumps(self.response).encode()


def _alerts(*rules):
    """Build a wazuh-alerts _search response from (ts, rule_id, level) tuples."""
    return {"hits": {"hits": [
        {"_source": {"@timestamp": ts.isoformat().replace("+00:00", "Z"),
                     "rule": {"id": rid, "level": lvl,
                              "description": f"rule {rid}"},
                     "agent": {"ip": "172.18.0.2", "name": "web01"}}}
        for ts, rid, lvl in rules]}}


# -- query construction ------------------------------------------------------
def test_wazuh_builds_timerange_target_and_technique_query():
    tr = FakeTransport(_alerts())
    wz = WazuhTelemetryBackend("https://indexer:9200", transport=tr)
    wz.query("wazuh", "http://172.18.0.2:3000/x", T0, T0 + timedelta(seconds=300),
             technique="T1190")
    body = tr.last["body"]
    assert "/wazuh-alerts-*/_search" in tr.last["url"]
    filt = body["query"]["bool"]["filter"]
    rng = filt[0]["range"]["@timestamp"]
    assert rng["gte"] == T0.isoformat()
    # target normalised to bare host in the should-match block
    shoulds = json.dumps(filt[1])
    assert "172.18.0.2" in shoulds and "3000" not in shoulds
    # technique filter present
    assert any(f.get("term", {}).get("rule.mitre.id") == "T1190" for f in filt)


def test_wazuh_only_answers_its_own_source():
    tr = FakeTransport(_alerts((T0, "100", 5)))
    wz = WazuhTelemetryBackend("https://indexer:9200", transport=tr)
    assert wz.query("edr", "172.18.0.2", T0, T0 + timedelta(seconds=60)) == []
    assert tr.last is None  # never issued a request for a foreign source


# -- mapping -----------------------------------------------------------------
def test_wazuh_maps_hits_to_detection_events():
    hit_ts = T0 + timedelta(seconds=12)
    tr = FakeTransport(_alerts((hit_ts, "5710", 8)))
    wz = WazuhTelemetryBackend("https://indexer:9200", transport=tr)
    events = wz.query("wazuh", "172.18.0.2", T0, T0 + timedelta(seconds=300))
    assert len(events) == 1
    e = events[0]
    assert e.source == "wazuh" and e.rule_id == "5710" and e.severity == "8"
    assert e.alerted is True and e.blocked is False
    assert e.ts == hit_ts


def test_wazuh_query_http_error_raises():
    from safeguard.oracle.backends.http import TelemetryQueryError
    tr = FakeTransport({"error": "unauthorized"}, status=401)
    wz = WazuhTelemetryBackend("https://indexer:9200", transport=tr)
    try:
        wz.query("wazuh", "172.18.0.2", T0, T0 + timedelta(seconds=60))
        assert False, "expected TelemetryQueryError"
    except TelemetryQueryError:
        pass


def test_normalize_target_strips_scheme_port_and_cidr():
    n = HttpTelemetryBackend.normalize_target
    assert n("https://172.18.0.2:3000/app") == "172.18.0.2"
    assert n("172.18.0.2/32") == "172.18.0.2"
    assert n("web01:8080") == "web01"


# -- routing -----------------------------------------------------------------
def test_routing_dispatches_and_defaults_to_empty():
    tr = FakeTransport(_alerts((T0, "1", 5)))
    routing = RoutingTelemetryBackend({
        "wazuh": WazuhTelemetryBackend("https://indexer:9200", transport=tr)})
    assert routing.configured_sources == ["wazuh"]
    assert len(routing.query("wazuh", "172.18.0.2", T0, T0 + timedelta(60))) == 1
    # unconfigured source → no events (a real, surfaced gap)
    assert routing.query("edr", "172.18.0.2", T0, T0 + timedelta(60)) == []


# -- factory -----------------------------------------------------------------
def _settings(raw):
    return Settings(llm_model="m", llm_base_url=None,
                    llm_api_key_env="X", raw=raw)


def test_factory_returns_none_when_unconfigured():
    assert build_oracle_from_settings(_settings({"detection_oracle": {}})) is None


def test_factory_builds_wazuh_oracle_when_enabled():
    tr = FakeTransport(_alerts((T0, "1", 5)))
    s = _settings({"detection_oracle": {
        "wazuh": {"enabled": True, "indexer_url": "https://indexer:9200"}}})
    oracle = build_oracle_from_settings(s, transport=tr)
    assert isinstance(oracle, DetectionOracle)
    backend = oracle.connectors[0].backend
    assert backend.configured_sources == ["wazuh"]


# -- end-to-end observe ------------------------------------------------------
def test_observe_detected_with_ttd():
    hit_ts = T0 + timedelta(seconds=20)
    tr = FakeTransport(_alerts((hit_ts, "5710", 10)))
    s = _settings({"detection_oracle": {
        "wazuh": {"enabled": True, "indexer_url": "https://indexer:9200"},
        "correlation_window_seconds": 300}})
    oracle = build_oracle_from_settings(s, transport=tr)
    result = oracle.observe(action_ref="scan", target="172.18.0.2",
                            technique="T1190", action_time=T0)
    assert result.verdict == Verdict.DETECTED
    assert result.ttd_seconds == 20.0
    assert result.rule_id == "5710"
    # wazuh detected; the other four sources are real gaps
    missed = [p for p in result.per_source if p["verdict"] == "MISSED"]
    assert {p["source"] for p in missed} == {"waf", "edr", "pam", "dam"}
