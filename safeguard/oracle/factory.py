"""Build a Detection Oracle from settings.

Reads the ``detection_oracle`` config block and wires the real, read-only
telemetry backends that are enabled (Wazuh today; WAF/EDR/PAM/DAM slot in behind
the same routing seam). Returns ``None`` when nothing is configured, so an
engagement runs exactly as before until an operator points it at a live stack.

Credentials are never read here — only the *names* of the env vars that hold
them; the backend resolves the actual secret from the environment at query time.
"""

from __future__ import annotations

from typing import Optional

from safeguard.config.models import Settings
from safeguard.oracle.backends.edr import EdrTelemetryBackend
from safeguard.oracle.backends.http import HttpTransport
from safeguard.oracle.backends.routing import RoutingTelemetryBackend
from safeguard.oracle.backends.waf import WafTelemetryBackend
from safeguard.oracle.backends.wazuh import WazuhTelemetryBackend
from safeguard.oracle.oracle import DetectionOracle


def build_oracle_from_settings(
    settings: Settings, *, transport: Optional[HttpTransport] = None,
) -> Optional[DetectionOracle]:
    cfg = (settings.raw.get("detection_oracle", {}) or {})
    window = int(cfg.get("correlation_window_seconds",
                         settings.correlation_window_seconds))
    routing = RoutingTelemetryBackend()

    wz = cfg.get("wazuh", {}) or {}
    indexer_url = wz.get("indexer_url") or wz.get("url")
    if wz.get("enabled") and indexer_url:
        routing.register("wazuh", WazuhTelemetryBackend(
            indexer_url,
            index_pattern=str(wz.get("index_pattern", "wazuh-alerts-*")),
            transport=transport,
            user_env=wz.get("user_env"),
            pass_env=wz.get("pass_env"),
            token_env=wz.get("token_env"),
            verify_tls=bool(wz.get("verify_tls", True)),
        ))

    waf = cfg.get("waf", {}) or {}
    waf_url = waf.get("indexer_url") or waf.get("url")
    if waf.get("enabled") and waf_url:
        routing.register("waf", WafTelemetryBackend(
            waf_url,
            index_pattern=str(waf.get("index_pattern", "modsec-*")),
            transport=transport,
            user_env=waf.get("user_env"),
            pass_env=waf.get("pass_env"),
            token_env=waf.get("token_env"),
            verify_tls=bool(waf.get("verify_tls", True)),
        ))

    edr = cfg.get("edr", {}) or {}
    edr_url = edr.get("indexer_url") or edr.get("url")
    if edr.get("enabled") and edr_url:
        routing.register("edr", EdrTelemetryBackend(
            edr_url,
            index_pattern=str(edr.get("index_pattern", "edr-alerts-*")),
            transport=transport,
            user_env=edr.get("user_env"),
            pass_env=edr.get("pass_env"),
            token_env=edr.get("token_env"),
            verify_tls=bool(edr.get("verify_tls", True)),
        ))

    # (PAM / DAM backends register here as they are implemented.)

    if not routing.configured_sources:
        return None
    return DetectionOracle.from_backend(routing, correlation_window_seconds=window)
