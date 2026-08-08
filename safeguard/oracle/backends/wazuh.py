"""Wazuh telemetry backend (read-only reference implementation).

Answers "did Wazuh see this?" by searching the Wazuh Indexer (OpenSearch)
``wazuh-alerts-*`` index over the action's time window and target. Wazuh alerts
live in the Indexer, not the manager API, so this queries the Indexer's
``_search`` endpoint with a dedicated read-only account.

Mapping (alert ``_source`` → :class:`DetectionEvent`):

* ``@timestamp``            → event time (for time-to-detect)
* ``rule.id``               → rule_id
* ``rule.level``            → severity
* ``rule.description``      → message
* an alert hit              → ``alerted = True`` (a rule fired)
* ``rule.mitre.id``         → matched against the action's ATT&CK technique

Wazuh is a detection (not prevention) source, so ``blocked`` stays False; the
:class:`WazuhConnector` already declares ``can_block = False``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from safeguard.oracle.backends.http import HttpTelemetryBackend
from safeguard.oracle.models import DetectionEvent


class WazuhTelemetryBackend(HttpTelemetryBackend):
    source_key = "wazuh"

    def __init__(self, base_url: str, *, index_pattern: str = "wazuh-alerts-*",
                 max_hits: int = 100, **kwargs) -> None:
        super().__init__(base_url, **kwargs)
        self.index_pattern = index_pattern
        self.max_hits = max_hits

    def _search_body(self, target: str, start: datetime, end: datetime,
                     technique: Optional[str]) -> dict:
        host = self.normalize_target(target)
        filters: list[dict] = [
            {"range": {"@timestamp": {
                "gte": start.isoformat(), "lte": end.isoformat()}}},
            # Target may appear as the monitored agent or as the source IP of the
            # observed activity — match either.
            {"bool": {"should": [
                {"term": {"agent.ip": host}},
                {"term": {"agent.name": host}},
                {"term": {"data.srcip": host}},
                {"term": {"data.dstip": host}},
            ], "minimum_should_match": 1}},
        ]
        if technique:
            filters.append({"term": {"rule.mitre.id": technique}})
        return {
            "size": self.max_hits,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": filters}},
        }

    def _query(self, target: str, start: datetime, end: datetime,
               technique: Optional[str]) -> list[DetectionEvent]:
        body = self._search_body(target, start, end, technique)
        resp = self._post_json(f"/{self.index_pattern}/_search", body)
        return self._map_hits(resp, target)

    def _map_hits(self, resp: dict, target: str) -> list[DetectionEvent]:
        events: list[DetectionEvent] = []
        hits = ((resp.get("hits") or {}).get("hits") or [])
        for hit in hits:
            src = hit.get("_source", {}) or {}
            rule = src.get("rule", {}) or {}
            ts = self._parse_ts(src.get("@timestamp"))
            if ts is None:
                continue
            level = rule.get("level")
            events.append(DetectionEvent(
                source=self.source_key,
                ts=ts,
                target=target,
                rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
                severity=str(level) if level is not None else None,
                message=rule.get("description", ""),
                alerted=True,     # a wazuh-alerts hit means a rule fired
                blocked=False,    # SIEM detection, not prevention
            ))
        return events

    @staticmethod
    def _parse_ts(value) -> Optional[datetime]:
        if not value:
            return None
        v = str(value).replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(v)
        except ValueError:
            return None
