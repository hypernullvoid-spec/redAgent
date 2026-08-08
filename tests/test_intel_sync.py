"""Phase 2 — intel mirror + sync tests.

All network is mocked via a FakeFetcher, so these are deterministic and run in
CI with no egress. They cover: the SQLite mirror, NVD/EPSS/ATT&CK parsing and
upsert, the mirror-selection factory, and ATT&CK name/tactic grounding.
"""

from safeguard.intel.attack import AttackMap
from safeguard.intel.nvd import (
    CVERecord,
    LocalNVDMirror,
    SqliteNVDMirror,
    open_mirror,
)
from safeguard.intel.sync import (
    AttackSync,
    EpssSync,
    NvdSync,
    parse_attack_stix,
    parse_epss_csv,
    parse_nvd_page,
)
from safeguard.tools.schema import Finding, Severity

ATTACK_STIX_KEY = "https://attack.example/enterprise-attack.json"


class FakeFetcher:
    def __init__(self, json_by_url=None, bytes_by_url=None):
        self.json_by_url = json_by_url or {}
        self.bytes_by_url = bytes_by_url or {}
        self.calls = []

    def get_json(self, url, headers=None):
        self.calls.append(url)
        # match on prefix so query strings (startIndex, dates) still resolve
        for key, val in self.json_by_url.items():
            if url.startswith(key):
                return val(url) if callable(val) else val
        raise AssertionError(f"unexpected get_json url: {url}")

    def get_bytes(self, url, headers=None):
        self.calls.append(url)
        return self.bytes_by_url[url]


_NVD_PAGE = {
    "totalResults": 1,
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2021-44228",
            "lastModified": "2023-01-01T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "Log4Shell RCE."},
                             {"lang": "es", "value": "ignore"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]},
            "weaknesses": [{"description": [{"value": "CWE-502"}]}],
            "references": [{"url": "https://example/log4j"}],
        }}
    ],
}


# -- SQLite mirror -----------------------------------------------------------
def test_sqlite_mirror_upsert_and_lookup(tmp_path):
    m = SqliteNVDMirror(tmp_path / "nvd.db")
    m.upsert_cve(CVERecord("cve-2021-44228", cvss=10.0, cwe="CWE-502",
                           description="Log4Shell", references=("https://x",)))
    assert len(m) == 1
    rec = m.lookup("CVE-2021-44228")  # case-insensitive
    assert rec.cvss == 10.0 and rec.cwe == "CWE-502"
    assert rec.references == ("https://x",)
    assert m.contains("cve-2021-44228") is True
    assert m.lookup("CVE-0000-0000") is None


def test_sqlite_mirror_epss_update_and_upsert_preserves_epss(tmp_path):
    m = SqliteNVDMirror(tmp_path / "nvd.db")
    m.upsert_cve(CVERecord("CVE-1", cvss=5.0))
    m.update_epss("CVE-1", 0.42)
    assert m.lookup("CVE-1").epss == 0.42
    # Re-upserting CVE metadata must NOT clobber the separately-synced EPSS.
    m.upsert_cve(CVERecord("CVE-1", cvss=6.0))
    assert m.lookup("CVE-1").cvss == 6.0
    assert m.lookup("CVE-1").epss == 0.42


# -- factory -----------------------------------------------------------------
def test_open_mirror_prefers_sqlite(tmp_path):
    db = tmp_path / "nvd.db"
    SqliteNVDMirror(db).upsert_cve(CVERecord("CVE-1"))
    js = tmp_path / "nvd.json"
    js.write_text("{}")
    assert isinstance(open_mirror(db, js), SqliteNVDMirror)


def test_open_mirror_falls_back_to_json_then_empty(tmp_path):
    js = tmp_path / "nvd.json"
    js.write_text('{"CVE-9": {"cvss": 1.0}}')
    m = open_mirror(tmp_path / "missing.db", js)
    assert isinstance(m, LocalNVDMirror) and m.contains("CVE-9")
    empty = open_mirror(tmp_path / "missing.db", tmp_path / "missing.json")
    assert len(empty) == 0


# -- NVD parse + sync --------------------------------------------------------
def test_parse_nvd_page_extracts_fields():
    (rec, last_mod), = parse_nvd_page(_NVD_PAGE)
    assert rec.cve_id == "CVE-2021-44228"
    assert rec.cvss == 10.0 and rec.cwe == "CWE-502"
    assert rec.description == "Log4Shell RCE."
    assert last_mod == "2023-01-01T00:00:00.000"


def test_nvd_sync_pages_and_upserts(tmp_path):
    m = SqliteNVDMirror(tmp_path / "nvd.db")
    fetcher = FakeFetcher(
        json_by_url={"https://services.nvd.nist.gov": _NVD_PAGE})
    res = NvdSync(m, fetcher, sleep=0, sleep_fn=lambda _: None).sync()
    assert res.source == "nvd" and res.upserted == 1
    assert m.contains("CVE-2021-44228")
    assert m.last_sync("nvd") is not None


# -- EPSS parse + sync -------------------------------------------------------
def test_parse_epss_csv_skips_comments_and_header():
    text = ("#model_version:v2024,score_date:2024-01-01\n"
            "cve,epss,percentile\n"
            "CVE-2021-44228,0.975,0.99\n"
            "CVE-1999-0001,0.001,0.10\n"
            "garbage-line\n")
    scores = parse_epss_csv(text)
    assert scores["CVE-2021-44228"] == 0.975
    assert len(scores) == 2


def test_epss_sync_only_annotates_known_cves(tmp_path):
    import gzip
    m = SqliteNVDMirror(tmp_path / "nvd.db")
    m.upsert_cve(CVERecord("CVE-2021-44228", cvss=10.0))
    csv = "cve,epss,percentile\nCVE-2021-44228,0.9,0.99\nCVE-OTHER,0.5,0.5\n"
    fetcher = FakeFetcher(bytes_by_url={"epss": gzip.compress(csv.encode())})
    res = EpssSync(m, fetcher, url="epss").sync()
    assert res.upserted == 1  # CVE-OTHER not in mirror → skipped
    assert m.lookup("CVE-2021-44228").epss == 0.9


# -- ATT&CK STIX -------------------------------------------------------------
_STIX = {
    "objects": [
        {"type": "attack-pattern", "name": "Exploit Public-Facing Application",
         "external_references": [
             {"source_name": "mitre-attack", "external_id": "T1190"}],
         "kill_chain_phases": [
             {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "course-of-action", "name": "ignore me"},
    ]
}


def test_parse_attack_stix_builds_catalog():
    cat = parse_attack_stix(_STIX)
    assert cat["T1190"]["name"] == "Exploit Public-Facing Application"
    assert cat["T1190"]["tactic"] == "Initial Access"


def test_attack_sync_writes_catalog(tmp_path):
    out = tmp_path / "attack_catalog.json"
    res = AttackSync(FakeFetcher(json_by_url={ATTACK_STIX_KEY: _STIX}),
                     url=ATTACK_STIX_KEY, out_path=out).sync()
    assert res.upserted == 1 and out.is_file()


def test_attackmap_grounds_names_from_catalog():
    # rule carries only an id + weak name; catalog supplies MITRE's real strings
    rules = [{"match": ["log4shell"], "technique_id": "T1190",
              "name": "placeholder", "tactic": "placeholder"}]
    catalog = {"T1190": {"name": "Exploit Public-Facing Application",
                         "tactic": "Initial Access"}}
    amap = AttackMap(rules, catalog)
    f = Finding(title="Log4Shell", asset_ref="h", source_tool="nuclei",
                severity=Severity.CRITICAL, description="log4shell rce")
    (tech,) = amap.map_finding(f)
    assert tech.name == "Exploit Public-Facing Application"
    assert tech.tactic == "Initial Access"
