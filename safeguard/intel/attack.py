"""MITRE ATT&CK technique mapping (local).

Maps a finding to ATT&CK techniques using local keyword rules. No runtime call
to attack.mitre.org. Rules load from ``config/intel/attack_map.yaml``; a built-in
default set is used if the file is absent so the mapper always works.

When a real ATT&CK STIX catalog is present (written by ``safeguard intel-sync``,
see :mod:`safeguard.intel.sync`), technique **names and tactics are grounded
against MITRE's own data** rather than the strings hardcoded in the rules — so a
rule can carry just a technique id and still emit the official name/tactic.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

from safeguard.tools.schema import Finding

_DEFAULT_PATH = Path("config/intel/attack_map.yaml")
_DEFAULT_CATALOG = Path("config/intel/attack_catalog.json")

_BUILTIN_RULES = [
    {"match": ["exposed", "manager", "public-facing", "default credential"],
     "technique_id": "T1190", "name": "Exploit Public-Facing Application",
     "tactic": "Initial Access"},
    {"match": ["xss", "cross-site scripting", "reflected"],
     "technique_id": "T1189", "name": "Drive-by Compromise",
     "tactic": "Initial Access"},
    {"match": ["sql injection", "sqli", "injection point"],
     "technique_id": "T1190", "name": "Exploit Public-Facing Application",
     "tactic": "Initial Access"},
    {"match": ["port", "service", "nmap"], "technique_id": "T1046",
     "name": "Network Service Discovery", "tactic": "Discovery"},
    {"match": ["directory", "content discovery", "gobuster"],
     "technique_id": "T1595", "name": "Active Scanning",
     "tactic": "Reconnaissance"},
    {"match": ["rce", "remote code execution", "log4shell", "ghostcat"],
     "technique_id": "T1203", "name": "Exploitation for Client Execution",
     "tactic": "Execution"},
]

# Ordering of ATT&CK tactics along a kill chain (for path ordering).
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion",
    "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration", "Impact",
]


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactic: str

    def as_dict(self) -> dict:
        return {"technique_id": self.technique_id, "name": self.name,
                "tactic": self.tactic}


def _load_catalog(path: str | Path) -> dict[str, dict]:
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


class AttackMap:
    def __init__(self, rules: Optional[list[dict]] = None,
                 catalog: Optional[dict[str, dict]] = None) -> None:
        self._rules = rules or _BUILTIN_RULES
        # {technique_id: {"name", "tactic", ...}} from the real STIX bundle.
        self._catalog = catalog or {}

    @classmethod
    def from_file(cls, path: str | Path = _DEFAULT_PATH,
                  catalog_path: str | Path = _DEFAULT_CATALOG) -> "AttackMap":
        catalog = _load_catalog(catalog_path)
        p = Path(path)
        if not p.is_file():
            return cls(_BUILTIN_RULES, catalog)
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        return cls(data.get("rules", _BUILTIN_RULES), catalog)

    def _technique(self, rule: dict) -> Technique:
        """Prefer MITRE's grounded name/tactic; fall back to the rule's own."""
        tid = rule["technique_id"]
        cat = self._catalog.get(tid)
        if cat:
            return Technique(tid, cat.get("name") or rule.get("name", tid),
                             cat.get("tactic") or rule.get("tactic", ""))
        return Technique(tid, rule.get("name", tid), rule.get("tactic", ""))

    def map_finding(self, finding: Finding) -> list[Technique]:
        haystack = " ".join([
            finding.title or "", finding.description or "",
            " ".join(str(t) for t in (finding.raw.get("tags") or [])),
            finding.source_tool or "",
        ]).lower()
        seen: dict[str, Technique] = {}
        for rule in self._rules:
            if any(kw.lower() in haystack for kw in rule.get("match", [])):
                t = self._technique(rule)
                seen[t.technique_id] = t
        return list(seen.values())

    @staticmethod
    def tactic_rank(tactic: str) -> int:
        return TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else len(TACTIC_ORDER)
