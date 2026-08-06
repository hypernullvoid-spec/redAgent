"""EDR telemetry backend (read-only).

Answers "did the endpoint stack flag (or contain) this?" by searching an EDR
alert index (OpenSearch/Elastic — Elastic Defend, Wazuh-as-EDR, or an EDR that
ships alerts to the log store) over the action window and target host. Like a
WAF, an EDR can *act*, so a detection that merely fired (``alerted`` ->
DETECTED) is distinguished from one where the process/behaviour was contained,
quarantined, or blocked (``blocked`` -> BLOCKED). ``EDRConnector.can_block`` is
already True.

EDR schemas vary widely, so field paths and the containment signal are
configurable, with sensible generic defaults. Read-only by construction.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from safeguard.oracle.backends.http import HttpTelemetryBackend
from safeguard.oracle.models import DetectionEvent

_DEFAULT_TARGET_FIELDS = (
    "host.ip",
    "host.name",
    "host.hostname",
    "agent.name",
    "source.ip",
    "destination.ip",
)
# event.action / response values that mean the threat was actively stopped.
_DEFAULT_CONTAINED = (
    "blocked", "prevented", "quarantined", "contained", "denied",
    "killed", "terminated", "isolation",
)


def _dig(src: dict, path: str) -> Any:
    cur: Any = src
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


class EdrTelemetryBackend(HttpTelemetryBackend):
    source_key = "edr"

    def __init__(self, base_url: str, *, index_pattern: str = "edr-alerts-*",
                 timestamp_field: str = "@timestamp",
                 target_fields: tuple[str, ...] = _DEFAULT_TARGET_FIELDS,
                 rule_field: str = "rule.name",
                 severity_field: str = "event.severity",
                 message_field: str = "message",
                 outcome_fields: tuple[str, ...] = ("event.action",
                                                    "event.outcome",
                                                    "endpoint.response"),
                 contained_values: tuple[str, ...] = _DEFAULT_CONTAINED,
                 max_hits: int = 100, **kwargs) -> None:
        super().__init__(base_url, **kwargs)
        self.index_pattern = index_pattern
        self.timestamp_field = timestamp_field
        self.target_fields = tuple(target_fields)
        self.rule_field = rule_field
        self.severity_field = severity_field
        self.message_field = message_field
        self.outcome_fields = tuple(outcome_fields)
        self.contained_values = {v.lower() for v in contained_values}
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
        body = self._search_body(target, start, end)
        # Optional ATT&CK correlation when the EDR tags techniques (ECS field).
        if technique:
            body["query"]["bool"]["filter"].append(
                {"term": {"threat.technique.id": technique}})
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
            rid = _dig(src, self.rule_field)
            sev = _dig(src, self.severity_field)
            events.append(DetectionEvent(
                source=self.source_key, ts=ts, target=target,
                rule_id=str(rid) if rid is not None else None,
                severity=str(sev) if sev is not None else None,
                message=str(_dig(src, self.message_field) or ""),
                alerted=True,
                blocked=self._is_contained(src),
            ))
        return events

    def _is_contained(self, src: dict) -> bool:
        for field in self.outcome_fields:
            val = _dig(src, field)
            if isinstance(val, str) and val.lower() in self.contained_values:
                return True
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
