# Resource ownership operations

This document covers operating the PostgreSQL ownership backend introduced in
M5.3 and the operator tooling added in M5.4. PostgreSQL ownership is
authoritative for governed execution. Approvals and audit records have a
separate optional PostgreSQL backend selected with `APPROVAL_AUDIT_BACKEND=postgres`;
see [approval and audit operations](approval-audit-operations.md) for its
provisioning and durability limits.

## 1. Administrative schema migration

Connect as a database administrator and apply the existing migration. The
application never runs migrations or creates roles.

```powershell
$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL = 'postgres://<admin-user>:<url-encoded-password>@db.example.com:5432/sentinelapi?sslmode=verify-full'
psql "$env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL" -f migrations\0001_resource_ownership.sql
Remove-Item Env:RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL
```

`RESOURCE_OWNERSHIP_ADMIN_DATABASE_URL` is an operator-only variable. The
server does not read it.

## 2. Database roles and least-privilege grants

Run these statements after the ownership table exists. Use placeholders such as
`<runtime-secret>` and `<writer-secret>`; never commit real credentials.

```sql
-- Runtime reader: lookups only.
CREATE ROLE sentinelapi_runtime LOGIN PASSWORD '<runtime-secret>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE sentinelapi TO sentinelapi_runtime;
GRANT USAGE ON SCHEMA public TO sentinelapi_runtime;
GRANT SELECT ON public.resource_ownership TO sentinelapi_runtime;

-- Ownership writer: sentinelctl only.
CREATE ROLE sentinelapi_writer LOGIN PASSWORD '<writer-secret>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE sentinelapi TO sentinelapi_writer;
GRANT USAGE ON SCHEMA public TO sentinelapi_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.resource_ownership TO sentinelapi_writer;

REVOKE CREATE, TEMP ON DATABASE sentinelapi FROM sentinelapi_runtime, sentinelapi_writer;
REVOKE CREATE ON SCHEMA public FROM sentinelapi_runtime, sentinelapi_writer;
```

Neither role needs schema creation, DDL, database creation or role creation.
The runtime role must remain read-only. The writer role is used only by
`sentinelctl ownership` and is never configured in the HTTP server.

## 3. Verify role attributes, ownership and memberships

The writer must not be a superuser, the table owner, or a member of any other
role. Membership matters even with `NOINHERIT`, because a member can explicitly
use `SET ROLE`.

```sql
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolinherit,
       rolreplication, rolbypassrls
FROM pg_roles
WHERE rolname IN ('sentinelapi_runtime', 'sentinelapi_writer');

SELECT member.rolname AS member_role, granted.rolname AS granted_role
FROM pg_auth_members m
JOIN pg_roles member ON member.oid = m.member
JOIN pg_roles granted ON granted.oid = m.roleid
WHERE member.rolname IN ('sentinelapi_runtime', 'sentinelapi_writer');
-- Expected: no rows.

SELECT tableowner
FROM pg_tables
WHERE schemaname = 'public' AND tablename = 'resource_ownership';
-- Expected: an administrative owner, never either runtime role.

SELECT d.datname, owner.rolname AS database_owner,
       owner.rolname = 'sentinelapi_writer' AS writer_owns_database
FROM pg_database d
JOIN pg_roles owner ON owner.oid = d.datdba
WHERE d.datname = '<database-name>';
-- Substitute the SentinelAPI database name (for example, sentinelapi).
-- Expected: writer_owns_database = false. The writer must not own the database.
```

Database ownership is an administrative privilege that can bypass table-level
grants, so the writer must not own the database. Remove any unintended
membership or ownership assignment before configuring credentials.

## 4. Configure credentials separately

Set the runtime reader URL only for the HTTP server. Set the writer URL only in
the operator shell that runs `sentinelctl ownership`. They are separate
credentials and must not be substituted for one another.

## Running sentinelctl

The writer DSN is required and is read only from:

```text
SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL
```

It is never accepted as a command-line flag. There is no fallback to
`RESOURCE_OWNERSHIP_DATABASE_URL`.

```powershell
$env:SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL = 'postgres://sentinelapi_writer:<url-encoded-password>@db.example.com:5432/sentinelapi?sslmode=verify-full'

# Insert-only; an existing resource is never overwritten.
sentinelctl ownership add --resource-type order --resource-id ord_1042 --tenant-id t_acme

# Retrieve one row.
sentinelctl ownership get --resource-type order --resource-id ord_1042

# Conditional transfer: only when the current tenant is t_acme.
sentinelctl ownership transfer --resource-type order --resource-id ord_1042 --from-tenant t_acme --to-tenant t_new --confirm

# Conditional delete: only when the current tenant is t_new.
sentinelctl ownership delete --resource-type order --resource-id ord_1042 --expect-tenant t_new --confirm

Remove-Item Env:SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL
```

Outputs contain resource metadata and `updated_at` in UTC. They never contain
the database URL or credentials.

## Availability and recovery

PostgreSQL is authoritative for ownership decisions. Runtime lookups are
uncached. Database unavailability fails closed with `OWNERSHIP_UNAVAILABLE`;
the service does not fall back to static ownership or cached data.

Operators should monitor connection failures, query latency, pool exhaustion,
`OWNERSHIP_UNAVAILABLE` responses and the health of the primary database.

Backups, point-in-time recovery and restore testing are required. Before
returning a restored database to service, verify that
`public.resource_ownership` exists with the expected columns, constraints and
unique resource key. The application performs startup schema validation, but
restore drills should still verify ownership data separately.

Automatic failover and transparent retry are not implemented by SentinelAPI.

## Replica consistency

Do not point runtime ownership authorization at an asynchronous replica. An
ownership transfer or deletion must be visible to subsequent authorization
decisions. A lagging replica can return stale ownership and undermine that
guarantee.

Keep runtime ownership lookups on the authoritative primary or a
demonstrably synchronous, strongly consistent endpoint. Replicas may be used
for separate reporting when stale results are acceptable. SentinelAPI has no
replica-selection or fallback mode.

## Credential rotation

The service does not hot-reload database credentials. A restart or rollout is
required.

### Runtime reader

1. Create a replacement runtime role with CONNECT, schema USAGE and SELECT only.
2. Put its secret in the operator secret manager.
3. Update `RESOURCE_OWNERSHIP_DATABASE_URL`.
4. Restart or roll out the service.
5. Verify health and ownership lookups.
6. Revoke the old role after successful verification.

### Ownership writer

1. Create a replacement writer role with SELECT, INSERT, UPDATE and DELETE only.
2. Put its secret in the operator secret manager.
3. Update `SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL` for the operator shell.
4. Verify add/get/transfer/delete against a disposable test record.
5. Revoke the old writer role.

Never put secrets in command-line flags, source-controlled files or shell
history.

## Time-of-check/time-of-use limits

Ownership is verified before approval creation, revalidated before approval
consumption, and checked before executor dispatch. It is still a preflight check
separate from a future external executor's side effect. A future external
executor must enforce ownership atomically at its own operation boundary when
the backing system supports that capability.
