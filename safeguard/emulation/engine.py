"""The emulation engine — runs techniques through the safety gates + Oracle.

Mirrors the guarantees of :class:`~safeguard.safety.pipeline.SafetyPipeline`: every
technique is checked (kill switch → scope → named-approver) and hash-chain audited
*before* any signal is emitted; a denial is returned as an outcome, never raised,
and no signal goes out. After a permitted emission the Detection Oracle is asked
what the stack saw, producing the per-action verdict + time-to-detect that roll up
into the coverage matrix, MTTD, and detection-rule validation.

The engine emits only through an injectable :class:`SignalEmitter` (default
:class:`NullEmitter`, which emits nothing), so it cannot itself perform a
destructive action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

from safeguard.emulation.catalog import EmulationTechnique
from safeguard.emulation.emitter import EmissionRecord, NullEmitter, SignalEmitter
from safeguard.oracle.coverage import CoverageMatrix
from safeguard.oracle.models import DetectionResult, Verdict
from safeguard.safety.approvals import ApprovalDecision, ApprovalStore
from safeguard.safety.audit import AuditLog
from safeguard.safety.exceptions import SafetyViolation
from safeguard.safety.killswitch import KillSwitch
from safeguard.safety.scope_guard import ScopeGuard, Target

NowFn = Callable[[], datetime]


@dataclass
class EmulationOutcome:
    """The result of emulating one technique against one target."""

    technique_id: str
    attack_id: str
    tactic: str
    target: str
    allowed: bool
    denial: Optional[str] = None
    emission: Optional[EmissionRecord] = None
    detection: Optional[DetectionResult] = None

    def as_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "attack_id": self.attack_id,
            "tactic": self.tactic,
            "target": self.target,
            "allowed": self.allowed,
            "denial": self.denial,
            "emitted": bool(self.emission and self.emission.emitted),
            "detection": self.detection.as_dict() if self.detection else None,
        }


@dataclass
class EmulationReport:
    """Everything an emulation run produced: per-action outcomes + coverage."""

    engagement_id: str
    outcomes: list[EmulationOutcome] = field(default_factory=list)
    coverage: CoverageMatrix = field(default_factory=CoverageMatrix)

    def as_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "outcomes": [o.as_dict() for o in self.outcomes],
            "coverage": self.coverage.summary(),
        }


class EmulationEngine:
    def __init__(
        self,
        *,
        engagement_id: str,
        scope_guard: ScopeGuard,
        audit: AuditLog,
        now_fn: NowFn,
        kill_switch: Optional[KillSwitch] = None,
        approvals: Optional[ApprovalStore] = None,
        oracle: Optional[object] = None,   # DetectionOracle | None (duck-typed)
        emitter: Optional[SignalEmitter] = None,
    ) -> None:
        self.engagement_id = engagement_id
        self.scope = scope_guard
        self.audit = audit
        self._now = now_fn
        self.kill = kill_switch or KillSwitch()
        self.approvals = approvals or ApprovalStore()
        self.oracle = oracle
        self.emitter: SignalEmitter = emitter or NullEmitter()

    # -- audit helper (same shape as SafetyPipeline) ----------------------
    def _audit(self, actor: str, action: str, **detail) -> None:
        self.audit.append(
            actor=actor, action=action, ts=self._now().isoformat(),
            params=detail.get("params"),
            detail={k: v for k, v in detail.items() if k != "params"},
        )

    def _gate(self, technique: EmulationTechnique, target: str,
              approver: Optional[str]) -> Optional[str]:
        """Run the pre-emission gates. Return a denial reason, or None if allowed."""
        # 1. Kill switch dominates.
        if self.kill.engaged:
            return "KillSwitchEngaged"
        # 2. Scope (fail-closed).
        try:
            tgt = Target(raw=target, ip=target if _looks_like_ip(target) else None)
            self.scope.check_target(tgt)
        except SafetyViolation as sv:
            return type(sv).__name__ + f": {sv}"
        # 3. Named-approver gate for active-validate techniques.
        if technique.requires_approval:
            req = self.approvals.create(
                engagement_id=self.engagement_id, tool=f"emulate:{technique.id}",
                target=target, technique=technique.attack_id,
                rationale=technique.description)
            # An operator may authorise the batch by naming a valid ROE approver.
            if approver and self.scope.is_approver(approver):
                self.approvals.resolve(req.request_id,
                                       decision=ApprovalDecision.APPROVED,
                                       approver=approver)
            if not self.approvals.is_approved(req.request_id):
                return ("ApprovalRequired: emulation of "
                        f"{technique.attack_id} needs a named approver")
        return None

    def run(
        self,
        techniques: list[EmulationTechnique],
        targets: list[str],
        *,
        approver: Optional[str] = None,
    ) -> EmulationReport:
        report = EmulationReport(engagement_id=self.engagement_id)
        for technique in techniques:
            for target in targets:
                report.outcomes.append(
                    self._run_one(technique, target, approver, report.coverage))
        self._audit("agent", "emulation.completed",
                    techniques=len(techniques), targets=len(targets),
                    actions=len(report.outcomes),
                    coverage_pct=report.coverage.coverage_pct(),
                    mean_ttd_seconds=report.coverage.mean_ttd())
        return report

    def _run_one(self, technique: EmulationTechnique, target: str,
                 approver: Optional[str], coverage: CoverageMatrix) -> EmulationOutcome:
        self._audit("agent", "emulation.proposed", technique=technique.id,
                    attack_id=technique.attack_id, tactic=technique.tactic,
                    target=target, safety_class=technique.safety_class)

        denial = self._gate(technique, target, approver)
        if denial is not None:
            self._audit("system", "emulation.denied", technique=technique.id,
                        attack_id=technique.attack_id, target=target, reason=denial)
            return EmulationOutcome(
                technique_id=technique.id, attack_id=technique.attack_id,
                tactic=technique.tactic, target=target, allowed=False, denial=denial)

        # Permitted: emit the (non-destructive) signal, then observe.
        action_time = self._now()
        emission = self.emitter.emit(technique, target)
        self._audit("agent", "emulation.emitted", technique=technique.id,
                    attack_id=technique.attack_id, target=target,
                    emitter=emission.emitter, emitted=emission.emitted,
                    non_destructive=emission.non_destructive)

        detection = self._observe(technique, target, action_time)
        coverage.add(detection)
        self._audit("agent", "emulation.observed", technique=technique.id,
                    attack_id=technique.attack_id, target=target,
                    verdict=detection.verdict.value, ttd_seconds=detection.ttd_seconds)
        return EmulationOutcome(
            technique_id=technique.id, attack_id=technique.attack_id,
            tactic=technique.tactic, target=target, allowed=True,
            emission=emission, detection=detection)

    def _observe(self, technique: EmulationTechnique, target: str,
                 action_time: datetime) -> DetectionResult:
        """Ask the Oracle what the Blue Team saw. Without an Oracle, the honest
        answer is MISSED (nothing observed) — never a fabricated detection."""
        if self.oracle is None:
            return DetectionResult(
                action_ref=technique.id, target=target,
                technique=technique.attack_id, verdict=Verdict.MISSED,
                source="none")
        return self.oracle.observe(
            action_ref=technique.id, target=target,
            technique=technique.attack_id, action_time=action_time)


def _looks_like_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
