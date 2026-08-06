"""Routing telemetry backend.

The Oracle's connectors each query one ``source`` (wazuh / waf / edr / pam /
dam). This backend routes a query to the per-source backend registered for it.
An unconfigured source returns **no events** — which the scorer reads as a
MISSED verdict. That is the honest, incremental posture: Wazuh can be live while
WAF/EDR/PAM/DAM are still empty, and every un-instrumented source shows up as a
real detection gap rather than being silently hidden.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from safeguard.oracle.models import DetectionEvent
from safeguard.oracle.telemetry import TelemetryBackend


class RoutingTelemetryBackend(TelemetryBackend):
    read_only = True

    def __init__(self, backends: Optional[dict[str, TelemetryBackend]] = None
                 ) -> None:
        # {source_key: backend}
        self._backends: dict[str, TelemetryBackend] = dict(backends or {})

    def register(self, source: str, backend: TelemetryBackend) -> None:
        self._backends[source] = backend

    @property
    def configured_sources(self) -> list[str]:
        return sorted(self._backends)

    def query(self, source: str, target: str, start: datetime, end: datetime,
              technique: Optional[str] = None) -> list[DetectionEvent]:
        backend = self._backends.get(source)
        if backend is None:
            return []  # unconfigured source → MISSED (a real gap, surfaced)
        return backend.query(source, target, start, end, technique)
