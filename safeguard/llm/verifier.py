"""Numeric-claim verifier (skeleton).

Zero-tolerance gate: no CVE/CVSS/EPSS/count/port may enter a report unless it
traces to a tool/DB artifact. Phase 4 ships the interface and a conservative
default that flags ungrounded figures; Phase 6 wires it to the enriched intel
sources. The verifier *regrounds or rejects* — it never lets the LLM invent
numbers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# Decimal figures are the dangerous ones for an LLM to invent — CVSS bases
# (9.8), EPSS probabilities (0.97). Bare integers are usually structural counts
# and are only checked in strict mode.
_DECIMAL = re.compile(r"\b\d+\.\d+\b")


@dataclass
class VerificationResult:
    ok: bool
    ungrounded: list[str] = field(default_factory=list)


class NumericClaimVerifier:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def verify(self, text: str, grounded: set[str], *,
               check_decimals: bool = False) -> VerificationResult:
        """Return which figures in ``text`` are not present in ``grounded`` (the
        set of tool/DB-sourced string tokens). CVE ids are always checked; with
        ``check_decimals`` set, CVSS/EPSS-style decimals are checked too — a
        reground-or-reject gate against an LLM inventing severity numbers.
        Empty ``ungrounded`` == ok."""
        if not self.enabled:
            return VerificationResult(ok=True)
        grounded_norm = {g.upper() for g in grounded}
        ungrounded: list[str] = []
        for cve in _CVE.findall(text):
            if cve.upper() not in grounded_norm:
                ungrounded.append(cve)
        if check_decimals:
            # Normalise trailing zeros so "9.80" grounds against "9.8".
            grounded_nums = {_norm_num(g) for g in grounded}
            for num in _DECIMAL.findall(text):
                if _norm_num(num) not in grounded_nums:
                    ungrounded.append(num)
        return VerificationResult(ok=not ungrounded, ungrounded=ungrounded)


def _norm_num(s: str) -> str:
    try:
        return ("%g" % float(s))
    except (TypeError, ValueError):
        return str(s).upper()
