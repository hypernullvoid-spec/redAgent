"""Real, read-only telemetry backends for the Detection Oracle.

Each backend implements ``TelemetryBackend.query`` against a live defensive
source using a dedicated **read-only** service account. Fetching is done through
an injectable :class:`HttpTransport`, so every backend is unit-testable with no
network and cannot accidentally mutate telemetry.
"""

from safeguard.oracle.backends.http import (
    HttpTransport,
    HttpTelemetryBackend,
    UrllibTransport,
)
from safeguard.oracle.backends.edr import EdrTelemetryBackend
from safeguard.oracle.backends.routing import RoutingTelemetryBackend
from safeguard.oracle.backends.waf import WafTelemetryBackend
from safeguard.oracle.backends.wazuh import WazuhTelemetryBackend

__all__ = [
    "HttpTransport",
    "HttpTelemetryBackend",
    "UrllibTransport",
    "RoutingTelemetryBackend",
    "WazuhTelemetryBackend",
    "WafTelemetryBackend",
    "EdrTelemetryBackend",
]
