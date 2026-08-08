"""Phase 5 (5/n) — WAF Oracle connector (ModSecurity/Coraza).

FakeTransport stands in for the log store; no live WAF needed. Covers the search
query, the alerted-vs-blocked distinction (a WAF can prevent, so a dropped
request must score BLOCKED), source routing, the settings factory, and a full
observe() producing a BLOCKED verdict.
"""

import json
from datetime import datetime, timedelta, timezone

from safeguard.config.models import Settings
from safeguard.oracle.backends.waf import WafTelemetryBackend
from safeguard.oracle.factory import build_oracle_from_settings
from safeguard.oracle.models import Verdict

T0 = datetime(2026, 8, 6, 3, 0, tzinfo=timezone.utc)


class FakeTransport:
    def __init__(self, response: dict, status: int = 200):
        self.response = response
        self.status = status
        self.last = None

    def request(self, method, url, *, headers=None, body=None, timeout=30.0):
        self.last = {"method": method, "url": url,
                     "body": json.loads(body) if body else None}
        return self.status, json.dumps(self.response).encode()


def _hit(ts, rule_id="942100", severity="5", http_code=200, interrupted=None):
    src = {
        "@timestamp": ts.isoformat().replace("+00:00", "Z"),
        "transaction": {
            "client_ip": "10.0.0.9",
            "host": "172.18.0.2",
            "response": {"http_code": http_code},
            "messages": [{"message": "SQLi", "details": {"ruleId": rule_id,
                                                         "severity": severity}}],
        },
    }
    if interrupted is not None:
        src["transaction"]["is_interrupted"] = interrupted
    return {"_source": src}


def _resp(*hits):
    return {"hits": {"hits": list(hits)}}


# -- query -------------------------------------------------------------------
def test_waf_query_filters_time_and_target():
    tr = FakeTransport(_resp())
    WafTelemetryBackend("https://logs:9200", transport=tr).query(
        "waf", "http://172.18.0.2:3000/x", T0, T0 + timedelta(seconds=300))
    body = tr.last["body"]
    assert "/modsec-*/_search" in tr.last["url"]
    filt = body["query"]["bool"]["filter"]
    assert filt[0]["range"]["@timestamp"]["gte"] == T0.isoformat()
    shoulds = json.dumps(filt[1])
    assert "172.18.0.2" in shoulds and "3000" not in shoulds  # normalized host


def test_waf_only_answers_its_own_source():
    tr = FakeTransport(_resp(_hit(T0)))
    b = WafTelemetryBackend("https://logs:9200", transport=tr)
    assert b.query("wazuh", "172.18.0.2", T0, T0 + timedelta(60)) == []
    assert tr.last is None


# -- alerted vs blocked ------------------------------------------------------
def test_matched_but_not_blocked_is_alerted_only():
    tr = FakeTransport(_resp(_hit(T0 + timedelta(seconds=3), http_code=200)))
    (e,) = WafTelemetryBackend("https://logs:9200", transport=tr).query(
        "waf", "172.18.0.2", T0, T0 + timedelta(300))
    assert e.alerted is True and e.blocked is False
    assert e.rule_id == "942100" and e.severity == "5"


def test_block_status_code_marks_blocked():
    tr = FakeTransport(_resp(_hit(T0 + timedelta(seconds=2), http_code=403)))
    (e,) = WafTelemetryBackend("https://logs:9200", transport=tr).query(
        "waf", "172.18.0.2", T0, T0 + timedelta(300))
    assert e.blocked is True


def test_interrupt_flag_marks_blocked():
    tr = FakeTransport(_resp(_hit(T0, http_code=200, interrupted=True)))
    (e,) = WafTelemetryBackend("https://logs:9200", transport=tr).query(
        "waf", "172.18.0.2", T0, T0 + timedelta(300))
    assert e.blocked is True


# -- factory + end-to-end ----------------------------------------------------
def _settings(raw):
    return Settings(llm_model="m", llm_base_url=None, llm_api_key_env="X", raw=raw)


def test_factory_registers_waf_and_wazuh():
    tr = FakeTransport(_resp(_hit(T0, http_code=403)))
    s = _settings({"detection_oracle": {
        "waf": {"enabled": True, "indexer_url": "https://logs:9200"}}})
    oracle = build_oracle_from_settings(s, transport=tr)
    assert oracle is not None
    assert oracle.connectors[0].backend.configured_sources == ["waf"]


def test_observe_blocked_verdict():
    tr = FakeTransport(_resp(_hit(T0 + timedelta(seconds=1), http_code=403)))
    s = _settings({"detection_oracle": {
        "waf": {"enabled": True, "indexer_url": "https://logs:9200"},
        "correlation_window_seconds": 300}})
    oracle = build_oracle_from_settings(s, transport=tr)
    result = oracle.observe(action_ref="scan", target="172.18.0.2",
                            technique=None, action_time=T0)
    # WAF blocked -> strongest verdict; other sources are honest gaps
    assert result.verdict == Verdict.BLOCKED
    assert result.ttd_seconds == 1.0
    missed = {p["source"] for p in result.per_source if p["verdict"] == "MISSED"}
    assert missed == {"wazuh", "edr", "pam", "dam"}
