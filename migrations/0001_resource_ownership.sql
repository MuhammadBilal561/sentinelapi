-- Resource ownership schema for the PostgreSQL-backed SentinelAPI provider.
-- Apply explicitly as a database administrator. The application never runs
-- migrations at startup.

CREATE TABLE IF NOT EXISTS public.resource_ownership (
    resource_type text NOT NULL
        CHECK (length(resource_type) BETWEEN 1 AND 64)
        CHECK (resource_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    resource_id text NOT NULL
        CHECK (resource_id ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    tenant_id text NOT NULL
        CHECK (tenant_id ~ '^t_[a-z0-9]{1,32}$'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (resource_type, resource_id)
);

COMMENT ON TABLE public.resource_ownership IS
    'Authoritative resource-to-tenant ownership. updated_at is an absolute timestamp; clients should render it in UTC.';
COMMENT ON COLUMN public.resource_ownership.updated_at IS
    'Last ownership update, maintained by the operator or provisioning process.';
