"""Lightweight in-process metrics.

Counters and gauges for the engagement (tools run, denials, findings, detection
verdicts). Deliberately dependency-free; a deployment exports these to
Prometheus/OTel. No wall-clock is captured here so the registry stays
deterministic and testable — callers pass any durations they measure.
"""

from __future__ import annotations

import re
import threading
from collections import defaultdict

# Prometheus metric names allow [a-zA-Z0-9_:]; our internal names use dots
# ("tool.proposed"), so sanitize on render.
_NAME_SANITIZE = re.compile(r"[^a-zA-Z0-9_:]")


class Metrics:
    def __init__(self) -> None:
        self._counters: dict[str, float] = defaultdict(float)
        self._gauges: dict[str, float] = {}
        self._lock = threading.Lock()

    def incr(self, name: str, value: float = 1.0, **labels) -> None:
        with self._lock:
            self._counters[self._key(name, labels)] += value

    def gauge(self, name: str, value: float, **labels) -> None:
        with self._lock:
            self._gauges[self._key(name, labels)] = value

    def get(self, name: str, **labels) -> float:
        key = self._key(name, labels)
        with self._lock:
            return self._counters.get(key, self._gauges.get(key, 0.0))

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return {**self._counters, **self._gauges}

    @staticmethod
    def _key(name: str, labels: dict) -> str:
        if not labels:
            return name
        tags = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
        return f"{name}{{{tags}}}"

    def prometheus(self) -> str:
        """Render the registry as Prometheus text exposition (v0.0.4).

        Sanitizes metric names, quotes+escapes label values, and emits one
        ``# TYPE`` line per metric family (counter/gauge)."""
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
        lines: list[str] = []
        emitted: set[str] = set()
        for series, mtype in ((counters, "counter"), (gauges, "gauge")):
            for key, value in sorted(series.items()):
                base, labels = _split_key(key)
                name = _sanitize_name(base)
                if name not in emitted:
                    lines.append(f"# TYPE {name} {mtype}")
                    emitted.add(name)
                lines.append(f"{name}{_render_labels(labels)} {_fmt(value)}")
        return "\n".join(lines) + ("\n" if lines else "")


def _sanitize_name(base: str) -> str:
    name = _NAME_SANITIZE.sub("_", base)
    # a metric name must not start with a digit
    return name if not name[:1].isdigit() else f"_{name}"


def _split_key(key: str) -> tuple[str, dict[str, str]]:
    if "{" not in key:
        return key, {}
    base, rest = key.split("{", 1)
    rest = rest.rstrip("}")
    labels: dict[str, str] = {}
    for pair in rest.split(","):
        if "=" in pair:
            k, v = pair.split("=", 1)
            labels[k] = v
    return base, labels


def _render_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    parts = [f'{_sanitize_name(k)}="{_escape(v)}"'
             for k, v in sorted(labels.items())]
    return "{" + ",".join(parts) + "}"


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(value)
