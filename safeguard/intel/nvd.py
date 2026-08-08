"""Local CVE/EPSS mirror.

CVE lookups hit an internal, India-resident mirror — never nvd.nist.gov at
runtime. Two backends implement the same read interface:

* :class:`LocalNVDMirror` — a JSON map ``{cve_id: {...}}``. Fine for a small,
  hand-curated set (the shipped sample) and for tests.
* :class:`SqliteNVDMirror` — a SQLite database that scales to the full NVD
  corpus (200k+ CVEs) with indexed lookups and cheap incremental updates. This
  is the production backend, populated by the out-of-band sync job
  (``safeguard.intel.sync`` / ``safeguard intel-sync``), never at runtime.

:func:`open_mirror` picks the SQLite backend when a mirror DB exists, else the
JSON file, else an empty mirror — so the agent always has a working lookup.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

_DEFAULT_JSON_PATH = Path("config/intel/nvd.sample.json")
_DEFAULT_DB_PATH = Path("config/intel/nvd.db")


@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    cvss: Optional[float] = None
    epss: Optional[float] = None
    cwe: Optional[str] = None
    description: str = ""
    references: tuple[str, ...] = field(default_factory=tuple)


@runtime_checkable
class Mirror(Protocol):
    """The read interface the agent depends on (both backends satisfy it)."""

    def lookup(self, cve_id: str) -> Optional[CVERecord]: ...
    def contains(self, cve_id: str) -> bool: ...
    def __len__(self) -> int: ...


class LocalNVDMirror:
    """JSON-file mirror. Read-only at runtime."""

    def __init__(self, records: Optional[dict[str, CVERecord]] = None) -> None:
        self._records = records or {}

    @classmethod
    def from_file(cls, path: str | Path = _DEFAULT_JSON_PATH) -> "LocalNVDMirror":
        p = Path(path)
        if not p.is_file():
            return cls({})
        data = json.loads(p.read_text(encoding="utf-8"))
        records = {
            cid.upper(): CVERecord(
                cve_id=cid.upper(),
                cvss=rec.get("cvss"),
                epss=rec.get("epss"),
                cwe=rec.get("cwe"),
                description=rec.get("description", ""),
                references=tuple(rec.get("references", []) or []),
            )
            for cid, rec in data.items()
        }
        return cls(records)

    def lookup(self, cve_id: str) -> Optional[CVERecord]:
        return self._records.get(cve_id.upper())

    def contains(self, cve_id: str) -> bool:
        return cve_id.upper() in self._records

    def __len__(self) -> int:
        return len(self._records)


class SqliteNVDMirror:
    """SQLite mirror. Scales to the full NVD corpus; indexed point lookups.

    The schema is written by the sync job (:mod:`safeguard.intel.sync`) via
    :meth:`upsert_cve` / :meth:`update_epss`. Runtime only ever reads.
    """

    def __init__(self, path: str | Path = _DEFAULT_DB_PATH) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS cves ("
                "cve_id TEXT PRIMARY KEY, cvss REAL, epss REAL, cwe TEXT, "
                "description TEXT, refs TEXT, last_modified TEXT)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS sync_meta ("
                "source TEXT PRIMARY KEY, last_sync TEXT, count INTEGER)"
            )

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    # -- writes (sync job only) ------------------------------------------
    def upsert_cve(self, rec: CVERecord, last_modified: str = "") -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO cves (cve_id, cvss, epss, cwe, description, refs, "
                "last_modified) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(cve_id) DO UPDATE SET "
                "cvss=excluded.cvss, cwe=excluded.cwe, "
                "description=excluded.description, refs=excluded.refs, "
                "last_modified=excluded.last_modified",
                (rec.cve_id.upper(), rec.cvss, rec.epss, rec.cwe,
                 rec.description, json.dumps(list(rec.references)), last_modified),
            )

    def update_epss(self, cve_id: str, epss: float) -> None:
        with self._conn() as c:
            c.execute("UPDATE cves SET epss=? WHERE cve_id=?",
                      (epss, cve_id.upper()))

    def record_sync(self, source: str, when: str, count: int) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO sync_meta (source, last_sync, count) VALUES (?,?,?) "
                "ON CONFLICT(source) DO UPDATE SET "
                "last_sync=excluded.last_sync, count=excluded.count",
                (source, when, count),
            )

    def last_sync(self, source: str) -> Optional[str]:
        with self._conn() as c:
            row = c.execute("SELECT last_sync FROM sync_meta WHERE source=?",
                            (source,)).fetchone()
        return row[0] if row else None

    # -- reads (runtime) -------------------------------------------------
    def lookup(self, cve_id: str) -> Optional[CVERecord]:
        with self._conn() as c:
            row = c.execute(
                "SELECT cve_id, cvss, epss, cwe, description, refs "
                "FROM cves WHERE cve_id=?", (cve_id.upper(),)
            ).fetchone()
        if row is None:
            return None
        refs = tuple(json.loads(row[5]) if row[5] else [])
        return CVERecord(cve_id=row[0], cvss=row[1], epss=row[2], cwe=row[3],
                         description=row[4] or "", references=refs)

    def contains(self, cve_id: str) -> bool:
        with self._conn() as c:
            return c.execute("SELECT 1 FROM cves WHERE cve_id=?",
                             (cve_id.upper(),)).fetchone() is not None

    def __len__(self) -> int:
        with self._conn() as c:
            return int(c.execute("SELECT COUNT(*) FROM cves").fetchone()[0])


def open_mirror(
    db_path: str | Path = _DEFAULT_DB_PATH,
    json_path: str | Path = _DEFAULT_JSON_PATH,
) -> Mirror:
    """Pick the best available mirror: SQLite DB > JSON file > empty."""
    if Path(db_path).is_file():
        return SqliteNVDMirror(db_path)
    if Path(json_path).is_file():
        return LocalNVDMirror.from_file(json_path)
    return LocalNVDMirror({})
