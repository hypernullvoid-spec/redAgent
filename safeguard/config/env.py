"""Minimal, stdlib ``.env`` loader — no foreign dependency.

Populates ``os.environ`` from a ``.env`` file so the ``${VAR}`` expansion in the
YAML loaders (and the LLM client's call-time key lookup) resolves local values
without exporting them by hand. Kept dependency-free on purpose: the sovereign
build must not pull in ``python-dotenv``.

Precedence is deliberate: **real environment variables always win.** A value
already present in ``os.environ`` (CI, a Kubernetes Secret, the sovereign secret
store) is never overwritten — the file is a convenience for local runs, not a
secret store. The file is discovered by walking up from the current directory, or
pinned explicitly via ``SAFEGUARD_DOTENV``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

_DEFAULT_NAME = ".env"
_auto_loaded = False  # guards the no-arg auto-load so it runs at most once


def find_dotenv(start: Optional[Path] = None, filename: str = _DEFAULT_NAME) -> Optional[Path]:
    """Locate a ``.env``: an explicit ``SAFEGUARD_DOTENV`` wins, else the nearest
    file walking up from ``start`` (default: cwd) to the filesystem root."""
    override = os.environ.get("SAFEGUARD_DOTENV")
    if override:
        p = Path(override)
        return p if p.is_file() else None
    here = (start or Path.cwd()).resolve()
    for directory in (here, *here.parents):
        candidate = directory / filename
        if candidate.is_file():
            return candidate
    return None


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse ``KEY=VALUE`` lines. Supports ``export`` prefixes, blank/`#` comment
    lines, and a single layer of surrounding matching quotes. Values are taken
    verbatim otherwise (no inline-comment stripping, so ``#`` may appear in a key)."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, sep, val = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        if not key:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[key] = val
    return out


def load_dotenv(path: Optional[str | Path] = None, *, override: bool = False) -> dict[str, str]:
    """Load a ``.env`` into ``os.environ`` and return the keys it *applied*.

    Existing environment variables are preserved unless ``override=True``. The
    no-argument form (used by the config loaders) runs at most once per process,
    so importing/loading config repeatedly is cheap and stable.
    """
    global _auto_loaded
    if path is None:
        if _auto_loaded:
            return {}
        _auto_loaded = True
        dotenv = find_dotenv()
    else:
        dotenv = Path(path)
    if not dotenv or not dotenv.is_file():
        return {}

    applied: dict[str, str] = {}
    for key, value in parse_dotenv(dotenv.read_text(encoding="utf-8")).items():
        if override or key not in os.environ:
            os.environ[key] = value
            applied[key] = value
    return applied
