"""Durable persistence backends for enterprise deployment.

The engine works with in-memory / SQLite stores out of the box; for a deployed,
multi-replica service the engagement checkpoints and the human-in-the-loop
approval queue must survive restarts and be shared across processes. This package
provides Postgres-backed implementations of the same interfaces
(:class:`~safeguard.graph.checkpoint.Checkpointer` and the ApprovalStore surface),
selectable via settings — no call-site changes.

The two ``build_*`` factories are the single seam the CLI / engagement assembly
uses to pick a backend from the ``state:`` block in settings, so no call site
needs to know which store it got. The DSN is resolved from the environment (the
env var named by ``state.dsn_env``), never inlined in a config file.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from safeguard.config.models import Settings
    from safeguard.graph.checkpoint import Checkpointer
    from safeguard.safety.approvals import ApprovalStore

_DEFAULT_DSN_ENV = "SAFEGUARD_DB_DSN"


def _state_cfg(settings: "Settings") -> dict:
    return (settings.raw.get("state", {}) or {})


def _resolve_dsn(state: dict) -> str:
    """Resolve the Postgres DSN from the env var named in ``state.dsn_env``.

    Fail closed: a Postgres backend without a DSN in the environment is a
    misconfiguration, not a silent fall-through to a non-durable store.
    """
    dsn_env = str(state.get("dsn_env", _DEFAULT_DSN_ENV))
    dsn = os.environ.get(dsn_env) or (state.get("dsn") or "")
    if not dsn:
        raise RuntimeError(
            f"state.backend is 'postgres' but no DSN found in ${{{dsn_env}}} "
            "(set the env var / secret, or point state.dsn_env at the right one)"
        )
    return dsn


def build_approval_store(settings: "Settings") -> "ApprovalStore":
    """Select the approval store from settings (``state.backend``).

    Default is the in-memory :class:`ApprovalStore`; ``postgres`` yields the
    durable, cross-replica store. Both share one interface, so the pipeline and
    orchestrator are unaffected by the choice.
    """
    state = _state_cfg(settings)
    backend = str(state.get("backend", "memory")).lower()
    if backend == "postgres":
        from safeguard.store.postgres import PostgresApprovalStore

        return PostgresApprovalStore(_resolve_dsn(state))
    from safeguard.safety.approvals import ApprovalStore

    return ApprovalStore()


def build_checkpointer(settings: "Settings", *, sqlite_path: str | Path) -> "Checkpointer":
    """Select the checkpointer from settings (``state.backend``).

    Default is the sovereign, on-disk :class:`SqliteCheckpointer`; ``postgres``
    yields the durable, cross-replica checkpointer. ``sqlite_path`` is used only
    for the sqlite backend.
    """
    state = _state_cfg(settings)
    backend = str(state.get("backend", "sqlite")).lower()
    if backend == "postgres":
        from safeguard.store.postgres import PostgresCheckpointer

        return PostgresCheckpointer(_resolve_dsn(state))
    from safeguard.graph.checkpoint import SqliteCheckpointer

    return SqliteCheckpointer(sqlite_path)
