"""Intelligence sync — the out-of-band job that populates the local mirror.

Downloads and normalises three sovereign-mirrorable sources into the local
store so the agent never calls a foreign API at runtime:

* **NVD 2.0** CVE feed  → CVSS, CWE, description, references  (:class:`NvdSync`)
* **EPSS** daily scores → exploit-likelihood per CVE          (:class:`EpssSync`)
* **MITRE ATT&CK** STIX → technique catalog (id/name/tactic)  (:class:`AttackSync`)

HTTP uses only the standard library (``urllib``) — no foreign SDK. All base URLs
are configurable so they can point at an internal sovereign mirror instead of
the public endpoints. Parsing is separated from fetching (:func:`parse_nvd_page`,
:func:`parse_epss_csv`, :func:`parse_attack_stix`) so the whole pipeline is
unit-testable without a network.
"""

from __future__ import annotations

import gzip
import json
import os
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Protocol

from safeguard.intel.nvd import CVERecord, SqliteNVDMirror

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_CSV_GZ = "https://epss.cyentia.com/epss_scores-current.csv.gz"
ATTACK_STIX = ("https://raw.githubusercontent.com/mitre/cti/master/"
               "enterprise-attack/enterprise-attack.json")

_ATTACK_CATALOG = Path("config/intel/attack_catalog.json")


class Fetcher(Protocol):
    def get_json(self, url: str, headers: Optional[dict] = None) -> dict: ...
    def get_bytes(self, url: str, headers: Optional[dict] = None) -> bytes: ...


class UrllibFetcher:
    """Default stdlib fetcher. No third-party HTTP dependency."""

    def __init__(self, timeout: float = 60.0) -> None:
        self.timeout = timeout

    def _open(self, url: str, headers: Optional[dict]) -> bytes:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.read()

    def get_json(self, url: str, headers: Optional[dict] = None) -> dict:
        return json.loads(self._open(url, headers).decode("utf-8"))

    def get_bytes(self, url: str, headers: Optional[dict] = None) -> bytes:
        return self._open(url, headers)


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------
def _cvss_from_metrics(metrics: dict) -> Optional[float]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            score = (entries[0].get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def parse_nvd_page(data: dict) -> list[tuple[CVERecord, str]]:
    """Normalise one NVD 2.0 response page into (CVERecord, last_modified)."""
    out: list[tuple[CVERecord, str]] = []
    for item in data.get("vulnerabilities", []) or []:
        cve = item.get("cve", {}) or {}
        cid = cve.get("id")
        if not cid:
            continue
        desc = ""
        for d in cve.get("descriptions", []) or []:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        cwe = None
        for w in cve.get("weaknesses", []) or []:
            for d in w.get("description", []) or []:
                v = d.get("value", "")
                if v.startswith("CWE-"):
                    cwe = v
                    break
            if cwe:
                break
        refs = tuple(r.get("url") for r in (cve.get("references") or [])
                     if r.get("url"))
        rec = CVERecord(
            cve_id=cid.upper(),
            cvss=_cvss_from_metrics(cve.get("metrics", {}) or {}),
            cwe=cwe, description=desc, references=refs,
        )
        out.append((rec, cve.get("lastModified", "")))
    return out


@dataclass
class SyncResult:
    source: str
    upserted: int
    pages: int = 0


class NvdSync:
    def __init__(self, mirror: SqliteNVDMirror, fetcher: Optional[Fetcher] = None,
                 *, base_url: str = NVD_API, api_key_env: str = "NVD_API_KEY",
                 page_size: int = 2000, sleep: float = 0.6,
                 sleep_fn: Callable[[float], None] = time.sleep) -> None:
        self.mirror = mirror
        self.fetcher = fetcher or UrllibFetcher()
        self.base_url = base_url
        self.api_key_env = api_key_env
        self.page_size = page_size
        self.sleep = sleep  # NVD rate limit: be gentle; higher without an API key
        self._sleep_fn = sleep_fn

    def _headers(self) -> dict:
        key = os.environ.get(self.api_key_env, "")
        return {"apiKey": key} if key else {}

    def sync(self, *, last_mod_start: Optional[str] = None,
             max_pages: Optional[int] = None) -> SyncResult:
        """Page through the NVD feed and upsert into the mirror.

        ``last_mod_start`` (ISO-8601) fetches only CVEs modified since then —
        the incremental path. ``max_pages`` bounds a run (useful for smoke runs).
        """
        headers = self._headers()
        start_index = 0
        pages = 0
        upserted = 0
        while True:
            url = f"{self.base_url}?resultsPerPage={self.page_size}&startIndex={start_index}"
            if last_mod_start:
                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
                url += f"&lastModStartDate={last_mod_start}&lastModEndDate={now}"
            data = self.fetcher.get_json(url, headers)
            for rec, last_mod in parse_nvd_page(data):
                self.mirror.upsert_cve(rec, last_modified=last_mod)
                upserted += 1
            pages += 1
            total = int(data.get("totalResults", 0))
            start_index += self.page_size
            if start_index >= total or (max_pages and pages >= max_pages):
                break
            self._sleep_fn(self.sleep)
        when = datetime.now(timezone.utc).isoformat()
        self.mirror.record_sync("nvd", when, len(self.mirror))
        return SyncResult("nvd", upserted, pages)


# ---------------------------------------------------------------------------
# EPSS
# ---------------------------------------------------------------------------
def parse_epss_csv(text: str) -> dict[str, float]:
    """Parse the EPSS CSV body (comment lines start with '#')."""
    scores: dict[str, float] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.lower().startswith("cve,"):
            continue
        parts = line.split(",")
        if len(parts) < 2:
            continue
        try:
            scores[parts[0].upper()] = float(parts[1])
        except ValueError:
            continue
    return scores


class EpssSync:
    def __init__(self, mirror: SqliteNVDMirror, fetcher: Optional[Fetcher] = None,
                 *, url: str = EPSS_CSV_GZ) -> None:
        self.mirror = mirror
        self.fetcher = fetcher or UrllibFetcher()
        self.url = url

    def sync(self) -> SyncResult:
        raw = self.fetcher.get_bytes(self.url)
        try:
            text = gzip.decompress(raw).decode("utf-8")
        except (OSError, EOFError):
            text = raw.decode("utf-8")  # allow a plain-CSV mirror
        scores = parse_epss_csv(text)
        updated = 0
        for cid, score in scores.items():
            # Only annotate CVEs already in the mirror (EPSS is huge; we keep the
            # NVD corpus as the source of truth for which CVEs exist).
            if self.mirror.contains(cid):
                self.mirror.update_epss(cid, score)
                updated += 1
        self.mirror.record_sync("epss", datetime.now(timezone.utc).isoformat(),
                                updated)
        return SyncResult("epss", updated)


# ---------------------------------------------------------------------------
# MITRE ATT&CK (STIX)
# ---------------------------------------------------------------------------
def parse_attack_stix(bundle: dict) -> dict[str, dict]:
    """Extract {technique_id: {name, tactic, deprecated}} from an ATT&CK STIX
    bundle (``type == attack-pattern`` objects)."""
    catalog: dict[str, dict] = {}
    for obj in bundle.get("objects", []) or []:
        if obj.get("type") != "attack-pattern":
            continue
        tid = None
        for ref in obj.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                tid = ref["external_id"]
                break
        if not tid:
            continue
        phases = obj.get("kill_chain_phases", []) or []
        tactic = ""
        for ph in phases:
            if ph.get("kill_chain_name") == "mitre-attack":
                # STIX phase names are kebab-case tactic shortnames.
                tactic = ph.get("phase_name", "").replace("-", " ").title()
                break
        catalog[tid] = {
            "name": obj.get("name", ""),
            "tactic": tactic,
            "deprecated": bool(obj.get("x_mitre_deprecated")
                               or obj.get("revoked")),
        }
    return catalog


class AttackSync:
    def __init__(self, fetcher: Optional[Fetcher] = None, *, url: str = ATTACK_STIX,
                 out_path: str | Path = _ATTACK_CATALOG) -> None:
        self.fetcher = fetcher or UrllibFetcher()
        self.url = url
        self.out_path = Path(out_path)

    def sync(self) -> SyncResult:
        bundle = self.fetcher.get_json(self.url)
        catalog = parse_attack_stix(bundle)
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self.out_path.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
        return SyncResult("attack", len(catalog))
