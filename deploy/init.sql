-- Durable state schema for the Safeguard agent (checkpoints + approval queue).
-- Kept byte-for-byte in sync with SCHEMA in safeguard/store/postgres.py; the
-- application also runs init_schema() at boot, so this file is a convenience for
-- pre-provisioning (docker-entrypoint-initdb.d, migrations) — both are idempotent.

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
