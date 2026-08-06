"""WAF telemetry backend (read-only) — ModSecurity / Coraza.

Answers "did the WAF see (and block) this?" by searching a log store
(OpenSearch/Elasticsearch) that receives ModSecurity/Coraza audit events over
the action's time window and target. Unlike the SIEM, a WAF can *prevent*, so
this backend distinguishes a rule that merely *fired* (``alerted``) from one that
*blocked* the request (``blocked``) — which the scorer promotes to the strongest
verdict, ``BLOCKED``. (``WAFConnector.can_block`` is already True.)

WAF/audit schemas vary by shipper, so the field locations and the block signal
are configurable, with ModSecurity-shaped defaults. Read-only by construction.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from safeguard.oracle.backends.http import HttpTelemetryBackend
from safeguard.oracle.models import DetectionEvent

_DEFAULT_TARGET_FIELDS = (
    "transaction.client_ip",
    "transaction.host",
    "transaction.request.headers.Host",
    "dest_ip",
    "host",
)


def _dig(src: dict, path: str) -> Any:
    """Fetch a dotted path from a nested dict; None if any hop is missing."""
    cur: Any = src
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


class WafTelemetryBackend(HttpTelemetryBackend):
    source_key = "waf"

    def __init__(self, base_url: str, *, index_pattern: str = "modsec-*",
                 timestamp_field: str = "@timestamp",
                 target_fields: tuple[str, ...] = _DEFAULT_TARGET_FIELDS,
                 block_status_codes: tuple[int, ...] = (403, 406),
                 response_code_path: str = "transaction.response.http_code",
                 messages_path: str = "transaction.messages",
                 max_hits: int = 100, **kwargs) -> None:
        super().__init__(base_url, **kwargs)
        self.index_pattern = index_pattern
        self.timestamp_field = timestamp_field
        self.target_fields = tuple(target_fields)
        self.block_status_codes = set(block_status_codes)
        self.response_code_path = response_code_path
        self.messages_path = messages_path
        self.max_hits = max_hits

    def _search_body(self, target: str, start: datetime, end: datetime) -> dict:
        host = self.normalize_target(target)
        return {
            "size": self.max_hits,
            "sort": [{self.timestamp_field: {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"range": {self.timestamp_field: {
                    "gte": start.isoformat(), "lte": end.isoformat()}}},
                {"bool": {"should": [{"term": {f: host}}
                                     for f in self.target_fields],
                          "minimum_should_match": 1}},
            ]}},
        }

    def _query(self, target: str, start: datetime, end: datetime,
               technique: Optional[str]) -> list[DetectionEvent]:
        # A WAF rule does not map to an ATT&CK technique, so technique is unused.
        body = self._search_body(target, start, end)
        resp = self._post_json(f"/{self.index_pattern}/_search", body)
        return self._map_hits(resp, target)

    def _map_hits(self, resp: dict, target: str) -> list[DetectionEvent]:
        events: list[DetectionEvent] = []
        for hit in ((resp.get("hits") or {}).get("hits") or []):
            src = hit.get("_source", {}) or {}
            ts = self._parse_ts(_dig(src, self.timestamp_field)
                                or src.get(self.timestamp_field))
            if ts is None:
                continue
            rule_id, severity, message = self._first_message(src)
            events.append(DetectionEvent(
                source=self.source_key, ts=ts, target=target,
                rule_id=rule_id, severity=severity, message=message,
                alerted=True,                 # a WAF rule matched
                blocked=self._is_blocked(src),
            ))
        return events

    def _first_message(self, src: dict) -> tuple[Optional[str], Optional[str], str]:
        messages = _dig(src, self.messages_path)
        if isinstance(messages, list) and messages:
            m0 = messages[0] if isinstance(messages[0], dict) else {}
            details = m0.get("details", {}) if isinstance(m0, dict) else {}
            rid = details.get("ruleId") or details.get("id")
            sev = details.get("severity")
            msg = m0.get("message", "") if isinstance(m0, dict) else ""
            return (str(rid) if rid is not None else None,
                    str(sev) if sev is not None else None, msg)
        # generic fallbacks
        rid = _dig(src, "rule.id") or src.get("rule_id")
        return (str(rid) if rid is not None else None, None,
                str(src.get("message", "")))

    def _is_blocked(self, src: dict) -> bool:
        # Explicit interrupt flags (Coraza / some shippers) win.
        for flag in ("transaction.is_interrupted", "blocked", "intercepted"):
            if bool(_dig(src, flag)):
                return True
        code = _dig(src, self.response_code_path)
        try:
            return int(code) in self.block_status_codes
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _parse_ts(value) -> Optional[datetime]:
        if not value:
            return None
        v = str(value).replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(v)
        except ValueError:
            return None
