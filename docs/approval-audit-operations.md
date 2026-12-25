# Approval and audit operations

SentinelAPI can persist approvals and the hash-chained audit ledger in PostgreSQL through `APPROVAL_AUDIT_BACKEND=postgres`; `memory` remains an explicit development/test backend. Approvals carry authorization-binding fingerprints in both the memory and durable approval modes (migration `0003`), and the durable audit schema is versioned with optional tenant attribution (migration `0004`).

## Provisioning

Apply migrations manually with an administrative connection:

```powershell
$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL = 'postgres://<admin>:<url-encoded-password>@db.example.com:5432/sentinelapi?sslmode=verify-full'
psql "$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL" -f migrations\0002_durable_approval_audit.sql
psql "$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL" -f migrations\0003_approval_authorization_binding.sql
psql "$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL" -f migrations\0004_audit_v3_tenant_attribution.sql
Remove-Item Env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL
```

All three migrations are required. Startup schema validation fails without the columns, constraints and triggers they create. Each migration is safe to re-apply.

The application never runs migrations at startup.

Create a dedicated runtime role. It must not own tables or be a member of an elevated role:

```sql
GRANT CONNECT ON DATABASE sentinelapi TO sentinelapi_approval;
GRANT USAGE ON SCHEMA public TO sentinelapi_approval;
GRANT SELECT, INSERT ON public.approval_records TO sentinelapi_approval;
GRANT UPDATE (status, reviewer_id, consumed_at) ON public.approval_records TO sentinelapi_approval;
GRANT SELECT, INSERT ON public.audit_events TO sentinelapi_approval;
GRANT SELECT, UPDATE ON public.audit_chain_head TO sentinelapi_approval;
REVOKE CREATE ON SCHEMA public FROM sentinelapi_approval;
```

The role receives no audit `UPDATE`, `DELETE` or `TRUNCATE`, no approval `DELETE`, and no DDL.

## Configuration

- `APPROVAL_AUDIT_BACKEND=memory` for development and tests.
- `APPROVAL_AUDIT_BACKEND=postgres` for durable storage.
- `APPROVAL_AUDIT_DATABASE_URL` is required for the PostgreSQL backend and must not be set when the memory backend is selected; it must be supplied through a protected secret environment variable.
- `APPROVAL_AUDIT_SCHEMA_TIMEOUT` defaults to `5s` and bounds startup schema validation.
- `APPROVAL_AUDIT_VERIFY_TIMEOUT` defaults to `30s` and independently bounds full audit-chain verification.
- `APPROVAL_AUDIT_QUERY_TIMEOUT` defaults to `5s` and bounds ordinary runtime persistence queries.
Explicitly supplied malformed, zero or negative timeout values are rejected during configuration loading, even when a non-PostgreSQL approval/audit backend is selected. Unset settings retain their defaults.

There is no fallback to either ownership DSN. Remote database connections require `sslmode=verify-full`; `disable` is limited to literal loopback IPs.

## Record format

Durable audit records carry a `format_version`. Format 2 records cannot carry a tenant ID. Format 3 records may carry a validated `tenant_id`, and format version regression is rejected by database triggers. Startup verification and the library verification APIs (`persistence.Store.VerifyContext` and `audit.Ledger.VerifyContext`) accept format 2, format 3 and mixed chains with non-decreasing versions; there is no operator-triggered runtime verification operation.

The service currently appends format 2 records; end-to-end tenant-attributed durable writes are not connected yet.

## Startup and recovery

PostgreSQL startup validates the durable schema and verifies the complete audit chain against the singleton chain head. The service refuses to listen on schema mismatch, sequence gaps, hash mismatch, or a head that disagrees with the final record.

Database outage fails closed. Durable reads never become an empty approval list or an empty audit history. Back up the database, test point-in-time recovery, and re-run chain verification after restore. A restored valid prefix may be shorter than the original history.

## Durability limits

PostgreSQL durability is not independent tamper-proof storage. A database administrator or sufficiently privileged attacker can replace records and head state. SentinelAPI provides no external checkpoint, retention, purge, or automatic migration. Storage grows over time.

Switching from memory to PostgreSQL cannot recover approvals or audit events that existed only in a prior process. Plan a maintenance restart and cutover.

## Monitoring

Monitor connection failures, pool exhaustion, query latency, storage growth, audit verification failures, and `APPROVAL_*/AUDIT_UNAVAILABLE` responses. Automatic failover, hot reload and retry of uncertain commits are not implemented.

Approval state and its approval audit event commit in one transaction. External executor side effects remain outside that transaction.
