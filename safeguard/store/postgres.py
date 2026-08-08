"""Postgres-backed durable state (checkpoints + approvals).

Implements the same interfaces as the in-memory / SQLite stores so an engagement
survives a restart and can be driven by more than one replica:

* :class:`PostgresCheckpointer` — the graph checkpoint history (resume/replay).
* :class:`PostgresApprovalStore` — the HITL approval queue (a parked engagement
  can be approved after the process that created it has restarted).

psycopg (v3) is an optional dependency (the ``deploy`` extra). The DSN is read
from the environment / secret store, never from a config file. Each operation
uses a short-lived connection — simple and correct; front with a pooler
(PgBouncer) in production.
"""

from __future__ import annotations

import uuid
from typing import Optional

from safeguard.graph.checkpoint import Checkpointer
from safeguard.safety.approvals import ApprovalDecision, ApprovalRequest

SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoints (
    thread_id  text    NOT NULL,
    step       integer NOT NULL,
    node       text    NOT NULL,
    state      jsonb   NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (thread_id, step)
);
CREATE TABLE IF NOT EXISTS approvals (
    request_id    text PRIMARY KEY,
    engagement_id text NOT NULL,
    tool          text,
    target        text,
    technique     text,
    rationale     text,
    decision      text NOT NULL DEFAULT 'pending',
    approver      text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz
);
CREATE INDEX IF NOT EXISTS approvals_pending_idx
    ON approvals (engagement_id) WHERE decision = 'pending';
"""


def _connect(dsn: str):
    try:
        import psycopg
    except ModuleNotFoundError as exc:  # pragma: no cover - import guard
        raise RuntimeError(
            "psycopg is not installed; run `pip install 'redblueai-safeguard[deploy]'`"
        ) from exc
    return psycopg.connect(dsn)


def init_schema(dsn: str) -> None:
    """Create tables if absent. Idempotent; safe to run on every boot."""
    with _connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(SCHEMA)
        conn.commit()


class PostgresCheckpointer(Checkpointer):
    def __init__(self, dsn: str, *, ensure_schema: bool = True) -> None:
        self.dsn = dsn
        if ensure_schema:
            init_schema(dsn)

    def put(self, thread_id: str, step: int, node: str, state: dict) -> None:
        from psycopg.types.json import Json
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO checkpoints (thread_id, step, node, state) "
                    "VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (thread_id, step) DO UPDATE "
                    "SET node = EXCLUDED.node, state = EXCLUDED.state",
                    (thread_id, step, node, Json(state)),
                )
            conn.commit()

    def latest(self, thread_id: str) -> Optional[dict]:
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT state FROM checkpoints WHERE thread_id = %s "
                    "ORDER BY step DESC LIMIT 1", (thread_id,))
                row = cur.fetchone()
        return row[0] if row else None

    def history(self, thread_id: str) -> list[dict]:
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT step, node, state FROM checkpoints "
                    "WHERE thread_id = %s ORDER BY step ASC", (thread_id,))
                rows = cur.fetchall()
        return [{"step": s, "node": n, "state": st} for s, n, st in rows]


class PostgresApprovalStore:
    """Durable approval queue — same interface as the in-memory ApprovalStore."""

    def __init__(self, dsn: str, *, ensure_schema: bool = True) -> None:
        self.dsn = dsn
        if ensure_schema:
            init_schema(dsn)

    def create(self, *, engagement_id: str, tool: str, target: str,
               technique: str, rationale: str,
               request_id: Optional[str] = None) -> ApprovalRequest:
        rid = request_id or uuid.uuid4().hex
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO approvals (request_id, engagement_id, tool, "
                    "target, technique, rationale, decision) "
                    "VALUES (%s, %s, %s, %s, %s, %s, 'pending')",
                    (rid, engagement_id, tool, target, technique, rationale))
            conn.commit()
        return ApprovalRequest(request_id=rid, engagement_id=engagement_id,
                               tool=tool, target=target, technique=technique,
                               rationale=rationale)

    def _row_to_req(self, row) -> ApprovalRequest:
        (rid, eng, tool, target, tech, rationale, decision, approver) = row
        return ApprovalRequest(
            request_id=rid, engagement_id=eng, tool=tool or "", target=target or "",
            technique=tech or "", rationale=rationale or "",
            decision=ApprovalDecision(decision), approver=approver)

    def get(self, request_id: str) -> Optional[ApprovalRequest]:
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT request_id, engagement_id, tool, target, technique, "
                    "rationale, decision, approver FROM approvals "
                    "WHERE request_id = %s", (request_id,))
                row = cur.fetchone()
        return self._row_to_req(row) if row else None

    def resolve(self, request_id: str, *, decision: ApprovalDecision,
                approver: str) -> ApprovalRequest:
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE approvals SET decision = %s, approver = %s, "
                    "resolved_at = now() WHERE request_id = %s "
                    "RETURNING request_id, engagement_id, tool, target, "
                    "technique, rationale, decision, approver",
                    (decision.value, approver, request_id))
                row = cur.fetchone()
            conn.commit()
        if row is None:
            raise KeyError(request_id)
        return self._row_to_req(row)

    def is_approved(self, request_id: Optional[str]) -> bool:
        if not request_id:
            return False
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT decision FROM approvals WHERE request_id = %s",
                            (request_id,))
                row = cur.fetchone()
        return bool(row and row[0] == ApprovalDecision.APPROVED.value)

    def pending(self) -> list[ApprovalRequest]:
        with _connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT request_id, engagement_id, tool, target, technique, "
                    "rationale, decision, approver FROM approvals "
                    "WHERE decision = 'pending'")
                rows = cur.fetchall()
        return [self._row_to_req(r) for r in rows]
