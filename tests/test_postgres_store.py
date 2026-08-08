"""Durability tests for the Postgres stores.

Run only when a Postgres DSN is provided via SAFEGUARD_TEST_PG_DSN (and psycopg
is installed); skipped otherwise so core CI stays green. Each test uses fresh
store instances for the read-back to prove state survives a process restart.
"""

import os
import uuid

import pytest

pytest.importorskip("psycopg")
DSN = os.environ.get("SAFEGUARD_TEST_PG_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="SAFEGUARD_TEST_PG_DSN not set")

from safeguard.safety.approvals import ApprovalDecision  # noqa: E402
from safeguard.store.postgres import (  # noqa: E402
    PostgresApprovalStore,
    PostgresCheckpointer,
)


def test_checkpointer_survives_restart():
    tid = f"eng-{uuid.uuid4().hex[:8]}"
    cp = PostgresCheckpointer(DSN)
    cp.put(tid, 0, "planner", {"phase": "plan", "n": 1})
    cp.put(tid, 1, "recon", {"phase": "recon", "n": 2})
    # a brand-new instance (as if the process restarted) sees the history
    cp2 = PostgresCheckpointer(DSN, ensure_schema=False)
    assert cp2.latest(tid)["phase"] == "recon"
    hist = cp2.history(tid)
    assert [h["node"] for h in hist] == ["planner", "recon"]
    assert hist[0]["state"]["n"] == 1


def test_checkpoint_upsert_same_step():
    tid = f"eng-{uuid.uuid4().hex[:8]}"
    cp = PostgresCheckpointer(DSN)
    cp.put(tid, 0, "planner", {"v": 1})
    cp.put(tid, 0, "planner", {"v": 2})  # same step -> upsert, not duplicate
    hist = cp.history(tid)
    assert len(hist) == 1 and hist[0]["state"]["v"] == 2


def test_approval_queue_survives_restart():
    eng = f"eng-{uuid.uuid4().hex[:8]}"
    store = PostgresApprovalStore(DSN)
    req = store.create(engagement_id=eng, tool="dalfox", target="10.0.0.5",
                       technique="xss", rationale="confirm signal")
    assert store.is_approved(req.request_id) is False

    # different instance approves (as another replica / after restart)
    store2 = PostgresApprovalStore(DSN, ensure_schema=False)
    assert any(p.request_id == req.request_id for p in store2.pending())
    resolved = store2.resolve(req.request_id, decision=ApprovalDecision.APPROVED,
                              approver="carol")
    assert resolved.approver == "carol"

    # original instance now sees it approved (shared durable state)
    assert store.is_approved(req.request_id) is True
    assert store.get(req.request_id).decision is ApprovalDecision.APPROVED
    assert all(p.request_id != req.request_id for p in store.pending())
