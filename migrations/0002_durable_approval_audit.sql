-- Durable approval and audit storage. Apply manually as an administrator.
-- The application never runs migrations at startup.

CREATE TABLE IF NOT EXISTS public.approval_records (
    id text PRIMARY KEY
        CHECK (id ~ '^apr_[0-9a-f]{16}$'),
    status text NOT NULL
        CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CONSUMED')),
    agent_id text NOT NULL,
    tool_name text NOT NULL,
    tool_version integer NOT NULL CHECK (tool_version > 0),
    tool_risk text NOT NULL CHECK (tool_risk IN ('read', 'write')),
    tool_executor text NOT NULL,
    fingerprint text NOT NULL,
    review_data jsonb,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    reviewer_id text NOT NULL DEFAULT '',
    consumed_at timestamptz,
    CHECK (expires_at > created_at),
    CONSTRAINT approval_records_state_ck CHECK (
        (status = 'PENDING'  AND reviewer_id = ''  AND consumed_at IS NULL) OR
        (status = 'APPROVED' AND reviewer_id <> '' AND consumed_at IS NULL) OR
        (status = 'REJECTED' AND reviewer_id <> '' AND consumed_at IS NULL) OR
        (status = 'EXPIRED'  AND reviewer_id = ''  AND consumed_at IS NULL) OR
        (status = 'CONSUMED' AND reviewer_id <> '' AND consumed_at IS NOT NULL
            AND consumed_at >= created_at AND consumed_at < expires_at)
    )
);

CREATE INDEX IF NOT EXISTS approval_records_status_idx
    ON public.approval_records (status);
CREATE INDEX IF NOT EXISTS approval_records_agent_tool_idx
    ON public.approval_records (agent_id, tool_name);
CREATE INDEX IF NOT EXISTS approval_records_created_id_idx
    ON public.approval_records (created_at, id);

CREATE TABLE IF NOT EXISTS public.audit_events (
    sequence bigint PRIMARY KEY CHECK (sequence > 0),
    at timestamptz NOT NULL,
    type text NOT NULL,
    approval_id text NOT NULL DEFAULT '',
    agent_id text NOT NULL,
    tool_name text NOT NULL,
    action_fingerprint text NOT NULL,
    reviewer_id text NOT NULL DEFAULT '',
    reason_code text NOT NULL DEFAULT '',
    previous_hash text NOT NULL,
    hash text NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_events_approval_idx
    ON public.audit_events (approval_id);
CREATE INDEX IF NOT EXISTS audit_events_type_idx
    ON public.audit_events (type);

CREATE TABLE IF NOT EXISTS public.audit_chain_head (
    id integer PRIMARY KEY CHECK (id = 1),
    sequence bigint NOT NULL CHECK (sequence >= 0),
    hash text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.audit_chain_head (id, sequence, hash)
VALUES (1, 0, 'sha256:0000000000000000000000000000000000000000000000000000000000000000')
ON CONFLICT (id) DO NOTHING;
