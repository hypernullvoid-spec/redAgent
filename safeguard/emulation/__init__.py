"""Adversary-emulation engine — safety-gated, non-destructive TTP simulation.

This package turns the platform from "scan for vulns" into "emulate an attacker's
TTPs and measure whether the Blue Team detects them." Each technique in the
:mod:`~safeguard.emulation.catalog` is ATT&CK-mapped and carries an *expected
detection* (which telemetry source SHOULD fire). The :class:`EmulationEngine`
drives each technique through the same safety primitives every other action uses
(scope guard, kill switch, named-approver gate, hash-chained audit), emits only a
**non-destructive signal** (default: a recorded no-op — see :mod:`emitter`), then
asks the Detection Oracle what the stack saw. The result is a coverage matrix
with per-technique / per-tactic **MTTD**, a **detection-rule validation** report
(observed vs. expected), and the gap feed the Detect/Act loops already consume.

Design constraint, enforced by construction: emulation NEVER performs the
destructive act. It proves the *signal* a real attack would leave so defenders
can close the gap — it does not dump data, open a shell, persist, or exfiltrate.
"""

from __future__ import annotations

from safeguard.emulation.catalog import (
    CATALOG,
    EmulationTechnique,
    by_tactic,
    get,
    select,
)
from safeguard.emulation.emitter import EmissionRecord, NullEmitter, SignalEmitter
from safeguard.emulation.engine import EmulationEngine, EmulationOutcome, EmulationReport
from safeguard.emulation.validation import (
    RuleValidation,
    ValidationSummary,
    validate_detections,
)

__all__ = [
    "CATALOG",
    "EmulationTechnique",
    "by_tactic",
    "get",
    "select",
    "EmissionRecord",
    "NullEmitter",
    "SignalEmitter",
    "EmulationEngine",
    "EmulationOutcome",
    "EmulationReport",
    "RuleValidation",
    "ValidationSummary",
    "validate_detections",
]
