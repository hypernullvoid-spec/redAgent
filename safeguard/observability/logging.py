"""Structured JSON logging.

Operational logs (not the security record — that is the hash-chained audit log).
One JSON object per line so a log pipeline (Loki/ELK) can index fields. Standard
library only; call :func:`configure` once at process start, then use
:func:`get_logger` and pass structured fields as kwargs via :func:`log_event`.

    log = get_logger("control_plane")
    log_event(log, "engagement.start", operator="alice", engagement_id="e1")
"""

from __future__ import annotations

import json
import logging
from typing import Any


class JsonFormatter(logging.Formatter):
    """Render a LogRecord as a single JSON line, merging structured extras."""

    _RESERVED = set(vars(logging.makeLogRecord({})))

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        # Merge any structured fields attached via `extra={...}`.
        for key, value in record.__dict__.items():
            if key not in self._RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, sort_keys=True)


def configure(level: int = logging.INFO) -> None:
    """Install the JSON formatter on the root handler (idempotent)."""
    root = logging.getLogger()
    root.setLevel(level)
    for h in root.handlers:
        h.setFormatter(JsonFormatter())
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"safeguard.{name}")


def log_event(logger: logging.Logger, event: str, *, level: int = logging.INFO,
              **fields: Any) -> None:
    """Emit a structured event. ``fields`` become top-level JSON keys."""
    logger.log(level, event, extra=fields)
