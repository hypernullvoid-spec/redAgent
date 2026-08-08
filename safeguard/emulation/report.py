"""Render an emulation run into the purple-team deliverables.

Produces an ATT&CK-coverage + MTTD + detection-rule-validation report (Markdown
and JSON) and reuses the existing Detect/Act integrations so emulation gaps flow
into the same rule-candidate / ticket pipeline that scan gaps already do.
"""

from __future__ import annotations

import json
from pathlib import Path

from safeguard.emulation.engine import EmulationReport
from safeguard.emulation.validation import ValidationSummary, validate_detections
from safeguard.integration.act import ActIntegration
from safeguard.integration.detect import DetectIntegration


def _report_data(report: EmulationReport, summary: ValidationSummary) -> dict:
    """Shape the emulation output into the dict the Detect/Act loops consume."""
    gaps = [
        {"technique": v.attack_id, "target": v.target, "verdict": v.observed_verdict,
         "expected_detection": ", ".join(v.expected_sources) or "SIEM/EDR"}
        for v in summary.validations if v.status == "FAIL"
    ]
    return {"gaps": gaps, "findings": [], "coverage": report.coverage.summary()}


def render_markdown(report: EmulationReport, summary: ValidationSummary) -> str:
    cov = report.coverage
    lines = [
        "# Adversary-Emulation & Detection-Validation Report", "",
        f"Engagement: `{report.engagement_id}`", "",
        "> Non-destructive breach-and-attack simulation. Each technique below is an "
        "ATT&CK-mapped emulation; verdicts come from the read-only Detection Oracle.",
        "",
        "## Summary", "",
        f"- Emulated actions: **{cov.total}**",
        f"- Detection coverage: **{cov.coverage_pct()}%**",
        f"- Mean time-to-detect (MTTD): **{_fmt(summary.mttd_seconds)}**",
        f"- Detection rules — PASS **{summary.passed}** · "
        f"FAIL **{summary.failed}** · UNTESTED **{summary.untested}**",
        f"- Verdicts: {cov.by_verdict()}",
        "",
        "## Detection-rule validation (observed vs. expected)", "",
        "| Technique | ATT&CK | Tactic | Target | Expected | Observed | TTD (s) | Result |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for v in summary.validations:
        lines.append(
            f"| {v.technique_id} | {v.attack_id} | {v.tactic} | {v.target} | "
            f"{v.expected_verdict} | {v.observed_verdict} | {_fmt(v.ttd_seconds)} | "
            f"{_badge(v.status)} |")

    lines += ["", "## MTTD by tactic", ""]
    if summary.mttd_by_tactic:
        lines += ["| Tactic | MTTD (s) |", "|---|---|"]
        lines += [f"| {t} | {_fmt(s)} |" for t, s in sorted(summary.mttd_by_tactic.items())]
    else:
        lines.append("_No detections timed — MTTD undefined for this run._")

    denied = [o for o in report.outcomes if not o.allowed]
    if denied:
        lines += ["", "## Denied by the safety layer (not emulated)", ""]
        lines += [f"- `{o.technique_id}` → {o.target}: {o.denial}" for o in denied]

    lines += ["", "## ATT&CK technique coverage", ""]
    lines += ["| ATT&CK | Actions | Verdicts |", "|---|---|---|"]
    for tech, cell in sorted(cov.by_technique().items()):
        total = sum(cell.values())
        lines.append(f"| {tech} | {total} | {cell} |")
    return "\n".join(lines) + "\n"


def write_reports(report: EmulationReport, out_dir: str | Path) -> dict[str, str]:
    """Write markdown + json + Detect/Act candidates. Returns the paths written."""
    summary = validate_detections(report)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    md = out / "emulation_report.md"
    js = out / "emulation_report.json"
    md.write_text(render_markdown(report, summary), encoding="utf-8")
    js.write_text(json.dumps(
        {"report": report.as_dict(), "validation": summary.as_dict()}, indent=2),
        encoding="utf-8")

    data = _report_data(report, summary)
    detect_path = DetectIntegration().push(data, out)
    act_paths = ActIntegration().push(data, out, min_priority="high")

    return {"markdown": str(md), "json": str(js),
            "detect_candidates": detect_path, **act_paths}


def _fmt(value) -> str:
    return "—" if value is None else f"{value}"


def _badge(status: str) -> str:
    return {"PASS": "✅ PASS", "FAIL": "❌ FAIL", "UNTESTED": "⚪ UNTESTED"}.get(
        status, status)
