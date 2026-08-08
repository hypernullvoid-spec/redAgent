"""Adversary-emulation engine: catalogue, safety gating, Oracle scoring,
detection-rule validation, MTTD, and reporting."""

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from safeguard.emulation import (
    CATALOG,
    EmulationEngine,
    NullEmitter,
    get,
    select,
    validate_detections,
)
from safeguard.emulation.report import render_markdown, write_reports
from safeguard.oracle.models import DetectionResult, Verdict
from safeguard.safety.audit import AuditLog
from safeguard.safety.killswitch import KillSwitch
from safeguard.safety.scope_guard import ScopeGuard


class FakeOracle:
    """Duck-typed DetectionOracle: returns a fixed verdict/TTD per observe()."""

    def __init__(self, verdict=Verdict.DETECTED, ttd=12.0):
        self.verdict = verdict
        self.ttd = ttd
        self.calls = 0

    def observe(self, *, action_ref, target, technique, action_time,
                window_seconds=None):
        self.calls += 1
        covered = self.verdict in (Verdict.BLOCKED, Verdict.DETECTED)
        return DetectionResult(
            action_ref=action_ref, target=target, technique=technique,
            verdict=self.verdict, source="aggregate",
            rule_id="R-100" if covered else None,
            ttd_seconds=self.ttd if covered else None,
            per_source=[{"source": "edr", "verdict": self.verdict.value,
                         "rule_id": "R-100", "ttd_seconds": self.ttd, "events": 1}])


def _now(roe):
    tz = ZoneInfo(roe.timezone)
    return lambda: datetime(2026, 8, 4, 3, 0, tzinfo=tz)  # a Tue 03:00, in window


def _engine(roe, *, oracle=None, kill=None, approvals=None, emitter=None):
    return EmulationEngine(
        engagement_id=roe.engagement_id, scope_guard=ScopeGuard(roe),
        audit=AuditLog(roe.engagement_id), now_fn=_now(roe),
        kill_switch=kill or KillSwitch(), approvals=approvals, oracle=oracle,
        emitter=emitter)


# -- catalogue -----------------------------------------------------------
def test_catalog_covers_requested_ttps():
    ids = {t.id for t in CATALOG}
    for wanted in ("web_shell", "reverse_shell", "credential_dump",
                   "ssh_bruteforce", "persistence_cron", "port_scan",
                   "privilege_escalation", "data_exfiltration"):
        assert wanted in ids


def test_every_technique_is_attack_mapped_and_gated():
    for t in CATALOG:
        assert t.attack_id.startswith("T")
        # offensive TTPs are approval-gated; only recon-grade may skip approval
        if t.safety_class != "active-recon":
            assert t.requires_approval


def test_select_unknown_raises():
    with pytest.raises(KeyError):
        select(["nope"])
    assert [t.id for t in select(["reverse_shell"])] == ["reverse_shell"]
    assert len(select(None)) == len(CATALOG)


# -- emitter is safe -----------------------------------------------------
def test_null_emitter_emits_no_signal():
    rec = NullEmitter().emit(get("reverse_shell"), "10.20.30.9")
    assert rec.emitted is False
    assert rec.non_destructive is True


# -- gating --------------------------------------------------------------
def test_out_of_scope_target_denied(roe):
    eng = _engine(roe, oracle=FakeOracle())
    report = eng.run([get("port_scan")], ["8.8.8.8"])
    o = report.outcomes[0]
    assert o.allowed is False
    assert "OutOfScope" in o.denial
    assert o.detection is None  # never observed — no signal for an out-of-scope host


def test_kill_switch_denies_everything(roe):
    kill = KillSwitch()
    kill.engage("test")
    report = _engine(roe, oracle=FakeOracle(), kill=kill).run(
        [get("port_scan")], ["10.20.30.44"])
    assert report.outcomes[0].denial == "KillSwitchEngaged"


def test_active_validate_requires_named_approver(roe):
    eng = _engine(roe, oracle=FakeOracle())
    # reverse_shell is active-validate → denied without an approver
    denied = eng.run([get("reverse_shell")], ["10.20.30.44"])
    assert denied.outcomes[0].allowed is False
    assert "ApprovalRequired" in denied.outcomes[0].denial


def test_named_approver_authorises_batch(roe):
    eng = _engine(roe, oracle=FakeOracle(verdict=Verdict.DETECTED))
    ok = eng.run([get("reverse_shell")], ["10.20.30.44"], approver="void")
    assert ok.outcomes[0].allowed is True
    assert ok.outcomes[0].detection.verdict is Verdict.DETECTED


def test_recon_technique_needs_no_approval(roe):
    ok = _engine(roe, oracle=FakeOracle()).run([get("port_scan")], ["10.20.30.44"])
    assert ok.outcomes[0].allowed is True


# -- oracle scoring + MTTD ----------------------------------------------
def test_coverage_and_mttd(roe):
    oracle = FakeOracle(verdict=Verdict.DETECTED, ttd=8.0)
    report = _engine(roe, oracle=oracle).run(
        select(["port_scan"]), ["10.20.30.44", "10.20.30.45"])
    assert report.coverage.total == 2
    assert report.coverage.coverage_pct() == 100.0
    assert report.coverage.mean_ttd() == 8.0


def test_missed_when_no_oracle(roe):
    report = _engine(roe, oracle=None).run([get("port_scan")], ["10.20.30.44"])
    assert report.outcomes[0].detection.verdict is Verdict.MISSED


# -- detection-rule validation ------------------------------------------
def test_validation_pass_fail_untested(roe):
    class RealEmitter:
        name = "test"

        def emit(self, technique, target):
            from safeguard.emulation.emitter import EmissionRecord
            return EmissionRecord(technique_id=technique.id, target=target,
                                  emitted=True, emitter=self.name)

    # DETECTED meets port_scan's expected DETECTED → PASS
    passing = _engine(roe, oracle=FakeOracle(Verdict.DETECTED),
                      emitter=RealEmitter()).run([get("port_scan")], ["10.20.30.44"])
    v = validate_detections(passing).validations[0]
    assert v.status == "PASS"

    # MISSED against an expected DETECTED → FAIL
    failing = _engine(roe, oracle=FakeOracle(Verdict.MISSED),
                      emitter=RealEmitter()).run([get("port_scan")], ["10.20.30.44"])
    assert validate_detections(failing).validations[0].status == "FAIL"

    # NullEmitter (no signal) → cannot validate → UNTESTED
    untested = _engine(roe, oracle=FakeOracle(Verdict.MISSED)).run(
        [get("port_scan")], ["10.20.30.44"])
    assert validate_detections(untested).validations[0].status == "UNTESTED"


def test_mttd_rollups_by_technique_and_tactic(roe):
    class RealEmitter:
        name = "t"

        def emit(self, technique, target):
            from safeguard.emulation.emitter import EmissionRecord
            return EmissionRecord(technique.id, target, True, self.name)

    report = _engine(roe, oracle=FakeOracle(Verdict.DETECTED, ttd=5.0),
                     emitter=RealEmitter()).run(
        select(["port_scan"]), ["10.20.30.44"])
    summary = validate_detections(report)
    assert summary.mttd_seconds == 5.0
    assert summary.mttd_by_technique["T1046"] == 5.0
    assert summary.mttd_by_tactic["Discovery"] == 5.0
    assert summary.passed == 1


# -- reporting -----------------------------------------------------------
def test_render_and_write_reports(roe, tmp_path):
    report = _engine(roe, oracle=FakeOracle(Verdict.DETECTED)).run(
        select(["port_scan", "reverse_shell"]), ["10.20.30.44"], approver="void")
    md = render_markdown(report, validate_detections(report))
    assert "Adversary-Emulation" in md
    assert "MTTD" in md and "T1059.004" in md

    write_reports(report, tmp_path)
    assert (tmp_path / "emulation_report.md").exists()
    assert (tmp_path / "emulation_report.json").exists()
    # gaps flow into the existing Detect/Act handoff
    assert (tmp_path / "detect_rule_candidates.json").exists()
