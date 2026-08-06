"""Backend selection from the ``state:`` settings block.

These exercise the factory seam without a live Postgres: the default (sovereign)
backends, and the fail-closed behaviour when Postgres is requested but no DSN is
present in the environment. The live Postgres path is covered by
``test_postgres_store.py`` (skipped without a DSN).
"""

import pytest

from safeguard.config.models import Settings
from safeguard.graph.checkpoint import SqliteCheckpointer
from safeguard.safety.approvals import ApprovalStore
from safeguard.store import build_approval_store, build_checkpointer


def _settings(state: dict | None) -> Settings:
    raw = {"state": state} if state is not None else {}
    return Settings(
        llm_model="test", llm_base_url=None, llm_api_key_env="X", raw=raw,
    )


def test_defaults_are_sovereign_local(tmp_path):
    # No state block at all -> in-memory approvals + sqlite checkpointer.
    s = _settings(None)
    assert isinstance(build_approval_store(s), ApprovalStore)
    cp = build_checkpointer(s, sqlite_path=tmp_path / "c.db")
    assert isinstance(cp, SqliteCheckpointer)


def test_explicit_sqlite_backend(tmp_path):
    s = _settings({"backend": "sqlite"})
    assert isinstance(build_approval_store(s), ApprovalStore)  # memory default
    assert isinstance(
        build_checkpointer(s, sqlite_path=tmp_path / "c.db"), SqliteCheckpointer
    )


def test_postgres_without_dsn_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("SAFEGUARD_DB_DSN", raising=False)
    s = _settings({"backend": "postgres", "dsn_env": "SAFEGUARD_DB_DSN"})
    with pytest.raises(RuntimeError, match="no DSN"):
        build_approval_store(s)
    with pytest.raises(RuntimeError, match="no DSN"):
        build_checkpointer(s, sqlite_path=tmp_path / "c.db")


def test_postgres_dsn_env_is_named_in_error(monkeypatch):
    monkeypatch.delenv("CUSTOM_DSN", raising=False)
    s = _settings({"backend": "postgres", "dsn_env": "CUSTOM_DSN"})
    with pytest.raises(RuntimeError, match="CUSTOM_DSN"):
        build_approval_store(s)
