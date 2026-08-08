"""Detection-rule validation + MTTD aggregation over an emulation run.

The coverage matrix already gives overall coverage % and mean time-to-detect.
This module answers the sharper, per-rule question the Blue Team actually asks:

    "For each TTP I emulated, did the detection I *expect* to exist actually fire,
     and how fast?"

For every emulated technique it compares the **observed** verdict against the
technique's **expected** verdict/sources (from the catalogue), yielding a
PASS / FAIL / UNTESTED validation and a per-technique and per-tactic MTTD. FAILs
are detection gaps to close; UNTESTED means the emulation was denied or emitted no
signal (e.g. the default NullEmitter), so no claim is made either way.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional

from safeguard.emulation.catalog import get
from safeguard.emulation.engine import EmulationReport
from safeguard.oracle.models import Verdict

# Best-first precedence, shared with the scorer's notion of "covered".
_PRECEDENCE = {"BLOCKED": 3, "DETECTED": 2, "PARTIAL": 1, "MISSED": 0, "NONE": 0}


@dataclass
class RuleValidation:
    technique_id: str
    attack_id: str
    tactic: str
    target: str
    expected_verdict: str
    observed_verdict: str
    expected_sources: list[str]
    fired_sources: list[str]
    status: str                      # PASS | FAIL | UNTESTED
    ttd_seconds: Optional[float] = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ValidationSummary:
    validations: list[RuleValidation] = field(default_factory=list)
    mttd_seconds: Optional[float] = None
    mttd_by_technique: dict[str, float] = field(default_factory=dict)
    mttd_by_tactic: dict[str, float] = field(default_factory=dict)

    @property
    def passed(self) -> int:
        return sum(1 for v in self.validations if v.status == "PASS")

    @property
    def failed(self) -> int:
        return sum(1 for v in self.validations if v.status == "FAIL")

    @property
    def untested(self) -> int:
        return sum(1 for v in self.validations if v.status == "UNTESTED")

    def as_dict(self) -> dict:
        return {
            "validations": [v.as_dict() for v in self.validations],
            "passed": self.passed, "failed": self.failed, "untested": self.untested,
            "mttd_seconds": self.mttd_seconds,
            "mttd_by_technique": self.mttd_by_technique,
            "mttd_by_tactic": self.mttd_by_tactic,
        }


def _status(expected: str, observed: str, emitted: bool) -> str:
    # Nothing was generated to detect → we cannot validate the rule either way.
    if not emitted:
        return "UNTESTED"
    # PASS when the stack did at least as well as expected (BLOCKED >= DETECTED …).
    if _PRECEDENCE.get(observed, 0) >= _PRECEDENCE.get(expected, 0) > 0:
        return "PASS"
    return "FAIL"


def validate_detections(report: EmulationReport) -> ValidationSummary:
    """Turn an :class:`EmulationReport` into per-rule PASS/FAIL + MTTD roll-ups."""
    summary = ValidationSummary()
    ttd_all: list[float] = []
    ttd_by_tech: dict[str, list[float]] = {}
    ttd_by_tac: dict[str, list[float]] = {}

    for o in report.outcomes:
        tech = get(o.technique_id)
        expected_verdict = tech.expected_verdict if tech else Verdict.DETECTED.value
        expected_sources = list(tech.expected_sources) if tech else []
        emitted = bool(o.emission and o.emission.emitted)

        observed = o.detection.verdict.value if o.detection else "NONE"
        fired = _fired_sources(o)
        ttd = o.detection.ttd_seconds if o.detection else None
        status = "UNTESTED" if not o.allowed else _status(
            expected_verdict, observed, emitted)

        summary.validations.append(RuleValidation(
            technique_id=o.technique_id, attack_id=o.attack_id, tactic=o.tactic,
            target=o.target, expected_verdict=expected_verdict,
            observed_verdict=observed, expected_sources=expected_sources,
            fired_sources=fired, status=status, ttd_seconds=ttd))

        if ttd is not None:
            ttd_all.append(ttd)
            ttd_by_tech.setdefault(o.attack_id, []).append(ttd)
            ttd_by_tac.setdefault(o.tactic, []).append(ttd)

    summary.mttd_seconds = _mean(ttd_all)
    summary.mttd_by_technique = {k: _mean(v) for k, v in ttd_by_tech.items()}
    summary.mttd_by_tactic = {k: _mean(v) for k, v in ttd_by_tac.items()}
    return summary


def _fired_sources(outcome) -> list[str]:
    if not outcome.detection:
        return []
    fired = []
    for ps in outcome.detection.per_source:
        v = ps.get("verdict", "MISSED")
        if _PRECEDENCE.get(v, 0) >= _PRECEDENCE["PARTIAL"]:
            fired.append(ps.get("source", "?"))
    return fired


def _mean(values: list[float]) -> Optional[float]:
    return round(sum(values) / len(values), 2) if values else None
