package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func postgresIntegrationDSNs(t *testing.T) (adminDSN, runtimeDSN, writerDSN, approvalAuditDSN string) {
	t.Helper()
	adminDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_ADMIN_DSN")
	runtimeDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_RUNTIME_DSN")
	writerDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_WRITER_DSN")
	approvalAuditDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_APPROVAL_AUDIT_DSN")
	if adminDSN == "" && runtimeDSN == "" && writerDSN == "" && approvalAuditDSN == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("PostgreSQL integration DSNs are required in CI")
		}
		t.Skip("PostgreSQL integration DSNs are not set")
	}
	if adminDSN == "" || runtimeDSN == "" || writerDSN == "" || approvalAuditDSN == "" {
		t.Fatal("all PostgreSQL integration DSNs must be set")
	}
	return adminDSN, runtimeDSN, writerDSN, approvalAuditDSN
}

func openIntegrationDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("cannot open the PostgreSQL test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		t.Fatal("cannot connect to the PostgreSQL test database")
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return "unknown"
}

func adminExec(t *testing.T, db *sql.DB, description, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s failed: SQLSTATE %s", description, sqlState(err))
	}
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func quoteLiteral(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `''`) + `'`
}

func ensureRuntimeRole(t *testing.T, admin *sql.DB, runtimeDSN string) (role string) {
	t.Helper()
	u, err := url.Parse(runtimeDSN)
	if err != nil || u.User == nil {
		t.Fatal("the runtime PostgreSQL DSN is invalid")
	}
	role = u.User.Username()
	password, _ := u.User.Password()
	database := strings.TrimPrefix(u.Path, "/")
	if role == "" || password == "" || database == "" {
		t.Fatal("the runtime PostgreSQL DSN must name a user, password and database")
	}
	var currentUser, currentDatabase string
	if err := admin.QueryRow(`SELECT current_user, current_database()`).Scan(&currentUser, &currentDatabase); err != nil {
		t.Fatal("cannot inspect the administrative PostgreSQL connection")
	}
	if role == currentUser {
		t.Fatal("the runtime PostgreSQL role must differ from the administrative role")
	}
	if database != currentDatabase {
		t.Fatal("the runtime PostgreSQL DSN must target the same test database")
	}

	var exists bool
	if err := admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
		t.Fatal("cannot inspect the runtime PostgreSQL role")
	}
	ident := quoteIdent(role)
	passwordLiteral := quoteLiteral(password)
	attributes := ` WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD ` + passwordLiteral
	if exists {
		adminExec(t, admin, "update runtime role", `ALTER ROLE `+ident+attributes)
	} else {
		adminExec(t, admin, "create runtime role", `CREATE ROLE `+ident+attributes)
	}
	adminExec(t, admin, "revoke public database create", `REVOKE CREATE, TEMP ON DATABASE `+quoteIdent(database)+` FROM PUBLIC`)
	adminExec(t, admin, "revoke runtime database create", `REVOKE CREATE, TEMP ON DATABASE `+quoteIdent(database)+` FROM `+ident)
	adminExec(t, admin, "grant database connect", `GRANT CONNECT ON DATABASE `+quoteIdent(database)+` TO `+ident)
	adminExec(t, admin, "grant schema usage", `GRANT USAGE ON SCHEMA public TO `+ident)
	adminExec(t, admin, "revoke public table privileges", `REVOKE ALL PRIVILEGES ON public.resource_ownership FROM PUBLIC`)
	adminExec(t, admin, "revoke runtime table privileges", `REVOKE ALL PRIVILEGES ON public.resource_ownership FROM `+ident)
	adminExec(t, admin, "grant runtime select", `GRANT SELECT ON public.resource_ownership TO `+ident)
	adminExec(t, admin, "revoke public schema create", `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	adminExec(t, admin, "revoke runtime schema create", `REVOKE CREATE ON SCHEMA public FROM `+ident)
	return role
}

func ensureWriterRole(t *testing.T, admin *sql.DB, writerDSN string) (role string) {
	t.Helper()
	u, err := url.Parse(writerDSN)
	if err != nil || u.User == nil {
		t.Fatal("the writer PostgreSQL DSN is invalid")
	}
	role = u.User.Username()
	password, _ := u.User.Password()
	database := strings.TrimPrefix(u.Path, "/")
	if role == "" || password == "" || database == "" {
		t.Fatal("the writer PostgreSQL DSN must name a user, password and database")
	}
	var currentUser, currentDatabase string
	if err := admin.QueryRow(`SELECT current_user, current_database()`).Scan(&currentUser, &currentDatabase); err != nil {
		t.Fatal("cannot inspect the administrative PostgreSQL connection")
	}
	if role == currentUser {
		t.Fatal("the writer PostgreSQL role must differ from the administrative role")
	}
	if database != currentDatabase {
		t.Fatal("the writer PostgreSQL DSN must target the same test database")
	}

	var exists bool
	if err := admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
		t.Fatal("cannot inspect the writer PostgreSQL role")
	}
	ident := quoteIdent(role)
	passwordLiteral := quoteLiteral(password)
	attributes := ` WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD ` + passwordLiteral
	if exists {
		adminExec(t, admin, "update writer role", `ALTER ROLE `+ident+attributes)
	} else {
		adminExec(t, admin, "create writer role", `CREATE ROLE `+ident+attributes)
	}
	adminExec(t, admin, "revoke writer database create", `REVOKE CREATE, TEMP ON DATABASE `+quoteIdent(database)+` FROM `+ident)
	adminExec(t, admin, "grant writer database connect", `GRANT CONNECT ON DATABASE `+quoteIdent(database)+` TO `+ident)
	adminExec(t, admin, "grant writer schema usage", `GRANT USAGE ON SCHEMA public TO `+ident)
	adminExec(t, admin, "revoke writer table privileges", `REVOKE ALL PRIVILEGES ON public.resource_ownership FROM `+ident)
	adminExec(t, admin, "grant writer table privileges", `GRANT SELECT, INSERT, UPDATE, DELETE ON public.resource_ownership TO `+ident)
	adminExec(t, admin, "revoke writer schema create", `REVOKE CREATE ON SCHEMA public FROM `+ident)
	assertWriterRoleIsolation(t, admin, role, database)
	return role
}

func assertWriterRoleIsolation(t *testing.T, admin *sql.DB, role, database string) {
	t.Helper()
	var super, createdb, createrole, inherit, replication, bypassRLS bool
	if err := admin.QueryRow(
		`SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls
		 FROM pg_roles WHERE rolname = $1`, role,
	).Scan(&super, &createdb, &createrole, &inherit, &replication, &bypassRLS); err != nil {
		t.Fatal("cannot inspect writer role attributes")
	}
	if super || createdb || createrole || inherit || replication || bypassRLS {
		t.Fatal("writer role has elevated PostgreSQL attributes")
	}

	rows, err := admin.Query(
		`SELECT 1 FROM pg_auth_members
		 WHERE member = (SELECT oid FROM pg_roles WHERE rolname = $1) LIMIT 1`, role,
	)
	if err != nil {
		t.Fatal("cannot inspect writer role memberships")
	}
	hasMembership := rows.Next()
	iterationErr := rows.Err()
	closeErr := rows.Close()
	if iterationErr != nil {
		t.Fatal("cannot read writer role memberships")
	}
	if closeErr != nil {
		t.Fatal("cannot close writer role membership query")
	}
	if hasMembership {
		t.Fatal("writer role must not be a member of any other role")
	}

	var tableOwner string
	if err := admin.QueryRow(
		`SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'resource_ownership'`,
	).Scan(&tableOwner); err != nil {
		t.Fatal("cannot inspect ownership table owner")
	}
	if tableOwner == role {
		t.Fatal("writer role must not own the ownership table")
	}
	var databaseOwner string
	if err := admin.QueryRow(`SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = $1`, database).Scan(&databaseOwner); err != nil {
		t.Fatal("cannot inspect database owner")
	}
	if databaseOwner == role {
		t.Fatal("writer role must not own the database")
	}
}

func ensureApprovalAuditRole(t *testing.T, admin *sql.DB, approvalDSN string) string {
	t.Helper()
	u, err := url.Parse(approvalDSN)
	if err != nil || u.User == nil {
		t.Fatal("the approval/audit PostgreSQL DSN is invalid")
	}
	role := u.User.Username()
	password, _ := u.User.Password()
	database := strings.TrimPrefix(u.Path, "/")
	if role == "" || password == "" || database == "" {
		t.Fatal("the approval/audit PostgreSQL DSN must name a user, password and database")
	}
	var currentUser, currentDatabase string
	if err := admin.QueryRow(`SELECT current_user, current_database()`).Scan(&currentUser, &currentDatabase); err != nil {
		t.Fatal("cannot inspect the administrative PostgreSQL connection")
	}
	if role == currentUser || database != currentDatabase {
		t.Fatal("the approval/audit role and database must be distinct from the administrative connection")
	}
	var exists bool
	if err := admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
		t.Fatal("cannot inspect the approval/audit role")
	}
	ident := quoteIdent(role)
	attributes := ` WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD ` + quoteLiteral(password)
	if exists {
		adminExec(t, admin, "update approval role", `ALTER ROLE `+ident+attributes)
	} else {
		adminExec(t, admin, "create approval role", `CREATE ROLE `+ident+attributes)
	}
	adminExec(t, admin, "grant approval connect", `GRANT CONNECT ON DATABASE `+quoteIdent(database)+` TO `+ident)
	adminExec(t, admin, "grant approval schema usage", `GRANT USAGE ON SCHEMA public TO `+ident)
	adminExec(t, admin, "revoke approval table privileges", `REVOKE ALL PRIVILEGES ON public.approval_records, public.audit_events, public.audit_chain_head FROM `+ident)
	adminExec(t, admin, "grant approval record read insert", `GRANT SELECT, INSERT ON public.approval_records TO `+ident)
	adminExec(t, admin, "grant approval record update columns", `GRANT UPDATE (status, reviewer_id, consumed_at) ON public.approval_records TO `+ident)
	adminExec(t, admin, "grant audit event read insert", `GRANT SELECT, INSERT ON public.audit_events TO `+ident)
	adminExec(t, admin, "grant audit head read update", `GRANT SELECT, UPDATE ON public.audit_chain_head TO `+ident)
	adminExec(t, admin, "revoke approval schema create", `REVOKE CREATE ON SCHEMA public FROM `+ident)
	return role
}
func applyOwnershipMigration(t *testing.T, adminDSN string) {
	t.Helper()
	migration, err := os.ReadFile(filepath.Join(repoRoot(), "migrations", "0001_resource_ownership.sql"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatal("cannot connect to the PostgreSQL test database for migration")
	}
	defer func() { _ = conn.Close(context.Background()) }()

	results := conn.PgConn().Exec(ctx, string(migration))
	if _, err := results.ReadAll(); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			t.Fatalf("cannot apply ownership migration: SQLSTATE %s", pgErr.Code)
		}
		t.Fatal("cannot apply ownership migration")
	}
}

func applyDurableMigration(t *testing.T, adminDSN string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatal("cannot connect to the PostgreSQL test database for durable migration")
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, name := range []string{"0002_durable_approval_audit.sql", "0003_approval_authorization_binding.sql", "0004_audit_v3_tenant_attribution.sql"} {
		migration, err := os.ReadFile(filepath.Join(repoRoot(), "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.PgConn().Exec(ctx, string(migration)).ReadAll(); err != nil {
			t.Fatalf("cannot apply durable migration %s", name)
		}
	}
}
func resetOwnership(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`TRUNCATE public.resource_ownership`); err != nil {
		t.Fatalf("cannot reset ownership test data: %v", err)
	}
}

func putOwnership(t *testing.T, db *sql.DB, resourceType, resourceID, tenantID string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO public.resource_ownership (resource_type, resource_id, tenant_id, updated_at)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (resource_type, resource_id)
		 DO UPDATE SET tenant_id = EXCLUDED.tenant_id, updated_at = EXCLUDED.updated_at`,
		resourceType, resourceID, tenantID, time.Now().UTC(),
	); err != nil {
		t.Fatalf("cannot write ownership test data: %v", err)
	}
}

func moveOwnership(t *testing.T, db *sql.DB, resourceType, resourceID, tenantID string) {
	t.Helper()
	putOwnership(t, db, resourceType, resourceID, tenantID)
}

func deleteOwnership(t *testing.T, db *sql.DB, resourceType, resourceID string) {
	t.Helper()
	if _, err := db.Exec(
		`DELETE FROM public.resource_ownership WHERE resource_type = $1 AND resource_id = $2`,
		resourceType, resourceID,
	); err != nil {
		t.Fatalf("cannot delete ownership test data: %v", err)
	}
}

func openPostgresOwnership(t *testing.T, dsn string) *ownership.PostgresProvider {
	t.Helper()
	provider, err := ownership.OpenPostgres(context.Background(), ownership.PostgresConfig{DatabaseURL: dsn})
	if err != nil {
		t.Fatalf("cannot open the PostgreSQL ownership provider: %v", err)
	}
	return provider
}

const expectedOwnershipTableComment = "Authoritative resource-to-tenant ownership. updated_at is an absolute timestamp; clients should render it in UTC."

func TestPostgresOwnershipIntegration(t *testing.T) {
	adminDSN, runtimeDSN, writerDSN, approvalAuditDSN := postgresIntegrationDSNs(t)
	db := openIntegrationDB(t, adminDSN)
	applyOwnershipMigration(t, adminDSN)
	applyDurableMigration(t, adminDSN)
	_ = ensureApprovalAuditRole(t, db, approvalAuditDSN)
	var tableComment sql.NullString
	if err := db.QueryRow(`SELECT obj_description('public.resource_ownership'::regclass, 'pg_class')`).Scan(&tableComment); err != nil {
		t.Fatal("cannot read the ownership table comment")
	}
	if !tableComment.Valid || tableComment.String != expectedOwnershipTableComment {
		t.Fatal("ownership table comment does not match the migration")
	}
	runtimeRole := ensureRuntimeRole(t, db, runtimeDSN)
	writerRole := ensureWriterRole(t, db, writerDSN)
	if writerRole == runtimeRole {
		t.Fatal("runtime and writer roles must differ")
	}

	t.Run("provider lookup lifecycle", func(t *testing.T) {
		resetOwnership(t, db)
		provider := openPostgresOwnership(t, runtimeDSN)
		defer provider.Close()
		putOwnership(t, db, "order", "ord_pg_1", "t_demo")
		if owner, err := provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_pg_1"}); err != nil || owner != "t_demo" {
			t.Fatalf("Owner = %q, %v", owner, err)
		}
		if _, err := provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_missing"}); !errors.Is(err, ownership.ErrNotFound) {
			t.Fatalf("missing resource error = %v", err)
		}
		moveOwnership(t, db, "order", "ord_pg_1", "t_other")
		if owner, err := provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_pg_1"}); err != nil || owner != "t_other" {
			t.Fatalf("reassigned Owner = %q, %v", owner, err)
		}
		deleteOwnership(t, db, "order", "ord_pg_1")
		if _, err := provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_pg_1"}); !errors.Is(err, ownership.ErrNotFound) {
			t.Fatalf("deleted resource error = %v", err)
		}
	})

	t.Run("reviewer approval and execution with postgres provider", func(t *testing.T) {
		resetOwnership(t, db)
		putOwnership(t, db, "order", "ord_1", "t_acme")
		provider := openPostgresOwnership(t, runtimeDSN)
		defer provider.Close()
		f := newGovernedHTTPFixtureWithOwnership(t, provider)
		agentToken := testToken(testSupportAgent)

		status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
		if status != http.StatusAccepted {
			t.Fatalf("pending execute: %d %s", status, body)
		}
		id := pendingApprovalID(t, body)
		if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), ""); status != http.StatusOK {
			t.Fatalf("reviewer approve: %d %s", status, body)
		}
		status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
		if status != http.StatusOK {
			t.Fatalf("approved execute: %d %s", status, body)
		}
		if calls := f.spy.Calls(); calls != 1 {
			t.Fatalf("executor calls = %d, want 1", calls)
		}
	})

	t.Run("changed postgres ownership denies approved action", func(t *testing.T) {
		resetOwnership(t, db)
		putOwnership(t, db, "order", "ord_1", "t_acme")
		provider := openPostgresOwnership(t, runtimeDSN)
		defer provider.Close()
		f := newGovernedHTTPFixtureWithOwnership(t, provider)
		agentToken := testToken(testSupportAgent)

		status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
		if status != http.StatusAccepted {
			t.Fatalf("pending execute: %d %s", status, body)
		}
		id := pendingApprovalID(t, body)
		if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), ""); status != http.StatusOK {
			t.Fatalf("reviewer approve: %d %s", status, body)
		}
		moveOwnership(t, db, "order", "ord_1", "t_other")
		status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
		if status != http.StatusForbidden || !strings.Contains(body, `"code":"OWNERSHIP_DENIED"`) {
			t.Fatalf("changed ownership execute: %d %s", status, body)
		}
		if got := approvalStatus(t, f, id); got != "APPROVED" {
			t.Fatalf("approval status = %s, want APPROVED", got)
		}
		if calls := f.spy.Calls(); calls != 0 {
			t.Fatalf("executor calls = %d, want 0", calls)
		}
	})

	t.Run("database outage creates no approval", func(t *testing.T) {
		resetOwnership(t, db)
		provider := openPostgresOwnership(t, runtimeDSN)
		f := newGovernedHTTPFixtureWithOwnership(t, provider)
		if err := provider.Close(); err != nil {
			t.Fatal(err)
		}
		status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", testToken(testSupportAgent), refundCall(""))
		if status != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"OWNERSHIP_UNAVAILABLE"`) {
			t.Fatalf("outage execute: %d %s", status, body)
		}
		stored, listErr := f.approvals.ListSummaries()
		if listErr != nil {
			t.Fatal(listErr)
		}
		if got := len(stored); got != 0 {
			t.Fatalf("approvals created = %d, want 0", got)
		}
		if calls := f.spy.Calls(); calls != 0 {
			t.Fatalf("executor calls = %d, want 0", calls)
		}
	})

	t.Run("database outage does not consume approved action", func(t *testing.T) {
		resetOwnership(t, db)
		putOwnership(t, db, "order", "ord_1", "t_acme")
		provider := openPostgresOwnership(t, runtimeDSN)
		f := newGovernedHTTPFixtureWithOwnership(t, provider)
		agentToken := testToken(testSupportAgent)

		status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
		if status != http.StatusAccepted {
			t.Fatalf("pending execute: %d %s", status, body)
		}
		id := pendingApprovalID(t, body)
		if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), ""); status != http.StatusOK {
			t.Fatalf("reviewer approve: %d %s", status, body)
		}
		if err := provider.Close(); err != nil {
			t.Fatal(err)
		}
		status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
		if status != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"OWNERSHIP_UNAVAILABLE"`) {
			t.Fatalf("outage execute: %d %s", status, body)
		}
		if got := approvalStatus(t, f, id); got != "APPROVED" {
			t.Fatalf("approval status = %s, want APPROVED", got)
		}
		if calls := f.spy.Calls(); calls != 0 {
			t.Fatalf("executor calls = %d, want 0", calls)
		}
	})
	t.Run("read-only runtime role", func(t *testing.T) {
		resetOwnership(t, db)
		putOwnership(t, db, "order", "ord_1", "t_acme")
		runtimeDB := openIntegrationDB(t, runtimeDSN)
		var owner string
		if err := runtimeDB.QueryRow(`SELECT tenant_id FROM public.resource_ownership WHERE resource_type = 'order' AND resource_id = 'ord_1'`).Scan(&owner); err != nil || owner != "t_acme" {
			t.Fatalf("runtime SELECT = %q, %v", owner, err)
		}
		denied := []struct {
			name string
			sql  string
		}{
			{"insert", `INSERT INTO public.resource_ownership (resource_type, resource_id, tenant_id) VALUES ('order', 'ord_new', 't_acme')`},
			{"update", `UPDATE public.resource_ownership SET tenant_id = 't_other' WHERE resource_type = 'order' AND resource_id = 'ord_1'`},
			{"delete", `DELETE FROM public.resource_ownership WHERE resource_type = 'order' AND resource_id = 'ord_1'`},
			{"truncate", `TRUNCATE public.resource_ownership`},
			{"create table", `CREATE TABLE public.forbidden_ownership_m53 (x integer)`},
			{"create temp table", `CREATE TEMP TABLE forbidden_temp_m53 (x integer)`},
			{"alter table", `ALTER TABLE public.resource_ownership ADD COLUMN forbidden integer`},
			{"drop table", `DROP TABLE public.resource_ownership`},
		}
		for _, tc := range denied {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := runtimeDB.Exec(tc.sql); err == nil {
					t.Fatal("the read-only runtime role performed a write or DDL operation")
				} else if state := sqlState(err); state != "42501" {
					t.Fatalf("SQLSTATE = %s, want 42501", state)
				}
			})
		}
		if err := runtimeDB.QueryRow(`SELECT tenant_id FROM public.resource_ownership WHERE resource_type = 'order' AND resource_id = 'ord_1'`).Scan(&owner); err != nil || owner != "t_acme" {
			t.Fatalf("ownership row changed: %q, %v", owner, err)
		}
	})

	t.Run("writer ownership administration", func(t *testing.T) {
		resetOwnership(t, db)
		store, err := ownership.OpenPostgresAdmin(context.Background(), ownership.PostgresConfig{DatabaseURL: writerDSN})
		if err != nil {
			t.Fatalf("cannot open the ownership writer store: %v", err)
		}
		defer store.Close()
		ref := ownership.ResourceRef{Type: "order", ID: "ord_writer"}
		created, err := store.Create(context.Background(), ref, "t_acme")
		if err != nil || created.TenantID != "t_acme" {
			t.Fatalf("Create = %+v, %v", created, err)
		}
		if _, err := store.Create(context.Background(), ref, "t_other"); !errors.Is(err, ownership.ErrAlreadyExists) {
			t.Fatalf("duplicate Create error = %v", err)
		}
		got, err := store.Get(context.Background(), ref)
		if err != nil || got.TenantID != "t_acme" {
			t.Fatalf("Get after duplicate = %+v, %v", got, err)
		}
		if _, err := store.Get(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_writer_missing"}); !errors.Is(err, ownership.ErrNotFound) {
			t.Fatalf("missing Get error = %v", err)
		}
		if _, err := store.Transfer(context.Background(), ref, "t_wrong", "t_new"); !errors.Is(err, ownership.ErrPrecondition) {
			t.Fatalf("wrong-owner Transfer error = %v", err)
		}
		if got, _ := store.Get(context.Background(), ref); got.TenantID != "t_acme" {
			t.Fatalf("wrong-owner transfer changed tenant to %s", got.TenantID)
		}
		transferred, err := store.Transfer(context.Background(), ref, "t_acme", "t_new")
		if err != nil || transferred.TenantID != "t_new" {
			t.Fatalf("Transfer = %+v, %v", transferred, err)
		}
		if !transferred.UpdatedAt.After(created.UpdatedAt) {
			t.Fatalf("updated_at did not advance: created %s, transferred %s", created.UpdatedAt, transferred.UpdatedAt)
		}
		if err := store.Delete(context.Background(), ref, "t_wrong"); !errors.Is(err, ownership.ErrPrecondition) {
			t.Fatalf("wrong-owner Delete error = %v", err)
		}
		if err := store.Delete(context.Background(), ref, "t_new"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := store.Get(context.Background(), ref); !errors.Is(err, ownership.ErrNotFound) {
			t.Fatalf("Get after delete error = %v", err)
		}
	})

	t.Run("writer role cannot SET ROLE", func(t *testing.T) {
		writerDB := openIntegrationDB(t, writerDSN)
		probe := fmt.Sprintf("writer_probe_%d", time.Now().UnixNano())
		adminExec(t, db, "create writer probe role", `CREATE ROLE `+quoteIdent(probe)+` NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`)
		defer adminExec(t, db, "drop writer probe role", `DROP ROLE IF EXISTS `+quoteIdent(probe))

		var current string
		if err := writerDB.QueryRow(`SELECT current_user`).Scan(&current); err != nil {
			t.Fatal("cannot determine the writer connection identity")
		}
		if current != writerRole {
			t.Fatalf("writer connection authenticated as %s, want %s", current, writerRole)
		}
		if _, err := writerDB.Exec(`SET ROLE ` + quoteIdent(probe)); err == nil {
			_, _ = writerDB.Exec(`RESET ROLE`)
			t.Fatal("the writer login was able to SET ROLE")
		} else if state := sqlState(err); state != "42501" {
			t.Fatalf("SET ROLE SQLSTATE = %s, want 42501", state)
		}
		if err := writerDB.QueryRow(`SELECT current_user`).Scan(&current); err != nil || current != writerRole {
			t.Fatalf("writer identity changed after SET ROLE denial: %s, %v", current, err)
		}
	})
	t.Run("writer privilege boundary", func(t *testing.T) {
		writerDB := openIntegrationDB(t, writerDSN)
		adminExec(t, db, "drop unrelated table", `DROP TABLE IF EXISTS public.ownership_unrelated_m53`)
		adminExec(t, db, "create unrelated table", `CREATE TABLE public.ownership_unrelated_m53 (value integer)`)
		adminExec(t, db, "drop forbidden schema", `DROP SCHEMA IF EXISTS writer_forbidden_m53 CASCADE`)
		adminExec(t, db, "drop forbidden role", `DROP ROLE IF EXISTS writer_forbidden_m53`)
		defer func() {
			adminExec(t, db, "cleanup unrelated table", `DROP TABLE IF EXISTS public.ownership_unrelated_m53`)
			adminExec(t, db, "cleanup forbidden schema", `DROP SCHEMA IF EXISTS writer_forbidden_m53 CASCADE`)
			adminExec(t, db, "cleanup forbidden role", `DROP ROLE IF EXISTS writer_forbidden_m53`)
		}()
		denied := []struct {
			name string
			sql  string
		}{
			{"create table", `CREATE TABLE public.writer_forbidden_m53 (x integer)`},
			{"alter ownership table", `ALTER TABLE public.resource_ownership ADD COLUMN writer_forbidden integer`},
			{"drop ownership table", `DROP TABLE public.resource_ownership`},
			{"create schema", `CREATE SCHEMA writer_forbidden_m53`},
			{"create role", `CREATE ROLE writer_forbidden_m53`},
			{"truncate ownership", `TRUNCATE public.resource_ownership`},
			{"insert unrelated", `INSERT INTO public.ownership_unrelated_m53 (value) VALUES (1)`},
			{"update unrelated", `UPDATE public.ownership_unrelated_m53 SET value = 2`},
			{"delete unrelated", `DELETE FROM public.ownership_unrelated_m53`},
		}
		for _, tc := range denied {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := writerDB.Exec(tc.sql); err == nil {
					t.Fatal("the ownership writer performed an operation outside its grants")
				} else if state := sqlState(err); state != "42501" {
					t.Fatalf("SQLSTATE = %s, want 42501", state)
				}
			})
		}
	})
	t.Run("durable audit persistence and restart", func(t *testing.T) {
		adminExec(t, db, "reset durable audit", `TRUNCATE public.audit_events`)
		adminExec(t, db, "reset durable approvals", `TRUNCATE public.approval_records`)
		adminExec(t, db, "reset durable head", `UPDATE public.audit_chain_head SET sequence = 0, hash = 'sha256:0000000000000000000000000000000000000000000000000000000000000000', format_version = 2, updated_at = now() WHERE id = 1`)
		openLedger := func() (*persistence.Store, *audit.Ledger) {
			store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: approvalAuditDSN})
			if err != nil {
				t.Fatalf("cannot open durable store: %v", err)
			}
			ledger, err := audit.New(audit.Config{Backend: store})
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			return store, ledger
		}
		store, ledger := openLedger()
		event := audit.Event{
			Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
			ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			ReasonCode:        audit.ReasonAllowed,
		}
		if _, err := ledger.AppendContext(context.Background(), event); err != nil {
			t.Fatalf("durable append: %v", err)
		}
		if err := ledger.VerifyContext(context.Background()); err != nil {
			t.Fatalf("durable verify: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, reopenedLedger := openLedger()
		defer reopened.Close()
		if err := reopenedLedger.VerifyContext(context.Background()); err != nil {
			t.Fatalf("restart verify: %v", err)
		}
		head, ok, err := reopenedLedger.HeadContext(context.Background())
		if err != nil || !ok || head.Sequence != 1 {
			t.Fatalf("restart head = %+v, %v, %v", head, ok, err)
		}
		runtimeDB := openIntegrationDB(t, approvalAuditDSN)
		fingerprint := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		for name, query := range map[string]string{
			"consumed requires consumed_at": `INSERT INTO public.approval_records
				(id,status,agent_id,tool_name,tool_version,tool_risk,tool_executor,fingerprint,created_at,expires_at,reviewer_id,consumed_at)
				VALUES ('apr_00000000000000aa','CONSUMED','support_bot','payments.refund',1,'write','mock.payments','` + fingerprint + `',now(),now()+interval '1 minute','reviewer_1',NULL)`,
			"pending forbids reviewer": `INSERT INTO public.approval_records
				(id,status,agent_id,tool_name,tool_version,tool_risk,tool_executor,fingerprint,created_at,expires_at,reviewer_id,consumed_at)
				VALUES ('apr_00000000000000bb','PENDING','support_bot','payments.refund',1,'write','mock.payments','` + fingerprint + `',now(),now()+interval '1 minute','reviewer_1',NULL)`,
		} {
			t.Run(name, func(t *testing.T) {
				if _, err := runtimeDB.Exec(query); err == nil {
					t.Fatal("invalid approval state was accepted")
				} else if state := sqlState(err); state != "23514" {
					t.Fatalf("SQLSTATE = %s, want 23514", state)
				}
			})
		}
	})
	t.Run("search path and shadow tables", func(t *testing.T) {
		resetOwnership(t, db)
		putOwnership(t, db, "order", "ord_1", "t_acme")
		const shadow = "shadow_m53"
		adminExec(t, db, "drop old shadow schema", `DROP SCHEMA IF EXISTS `+quoteIdent(shadow)+` CASCADE`)
		adminExec(t, db, "create shadow schema", `CREATE SCHEMA `+quoteIdent(shadow))
		defer adminExec(t, db, "drop shadow schema", `DROP SCHEMA IF EXISTS `+quoteIdent(shadow)+` CASCADE`)
		adminExec(t, db, "grant shadow usage", `GRANT USAGE ON SCHEMA `+quoteIdent(shadow)+` TO `+quoteIdent(runtimeRole))
		adminExec(t, db, "create shadow table", `CREATE TABLE `+quoteIdent(shadow)+`.resource_ownership (
			resource_type text NOT NULL,
			resource_id text NOT NULL,
			tenant_id text NOT NULL,
			updated_at timestamptz NOT NULL DEFAULT now(),
			CONSTRAINT shadow_resource_pk PRIMARY KEY (resource_type, resource_id)
		)`)
		adminExec(t, db, "grant shadow select", `GRANT SELECT ON `+quoteIdent(shadow)+`.resource_ownership TO `+quoteIdent(runtimeRole))
		adminExec(t, db, "insert shadow owner", `INSERT INTO `+quoteIdent(shadow)+`.resource_ownership (resource_type, resource_id, tenant_id) VALUES ('order', 'ord_1', 't_shadow')`)

		adminExec(t, db, "set runtime search path", `ALTER ROLE `+quoteIdent(runtimeRole)+` SET search_path = `+quoteIdent(shadow)+`, public`)
		defer adminExec(t, db, "reset runtime search path", `ALTER ROLE `+quoteIdent(runtimeRole)+` RESET search_path`)

		runtimeDB := openIntegrationDB(t, runtimeDSN)
		var searchPath string
		if err := runtimeDB.QueryRow(`SHOW search_path`).Scan(&searchPath); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(searchPath, shadow) || strings.Index(searchPath, shadow) > strings.Index(searchPath, "public") {
			t.Fatalf("unexpected search_path for shadow test: %q", searchPath)
		}

		provider := openPostgresOwnership(t, runtimeDSN)
		defer provider.Close()
		owner, err := provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_1"})
		if err != nil || owner != "t_acme" {
			t.Fatalf("shadow changed runtime ownership: %q, %v", owner, err)
		}

		adminExec(t, db, "remove stale backup", `DROP TABLE IF EXISTS public.resource_ownership_backup_m53`)
		adminExec(t, db, "move public table", `ALTER TABLE public.resource_ownership RENAME TO resource_ownership_backup_m53`)
		restored := false
		restore := func() {
			if restored {
				return
			}
			adminExec(t, db, "drop incompatible public table", `DROP TABLE IF EXISTS public.resource_ownership`)
			adminExec(t, db, "restore public table", `ALTER TABLE public.resource_ownership_backup_m53 RENAME TO resource_ownership`)
			restored = true
		}
		defer restore()
		adminExec(t, db, "create incompatible public table", `CREATE TABLE public.resource_ownership (
			resource_type text NOT NULL,
			resource_id text NOT NULL,
			tenant_id text NOT NULL,
			updated_at timestamptz NOT NULL DEFAULT now()
		)`)
		adminExec(t, db, "grant incompatible public select", `GRANT SELECT ON public.resource_ownership TO `+quoteIdent(runtimeRole))
		if provider, err := ownership.OpenPostgres(context.Background(), ownership.PostgresConfig{DatabaseURL: runtimeDSN}); err == nil {
			provider.Close()
			t.Fatal("a compatible shadow table made an incompatible public table pass startup validation")
		} else if !errors.Is(err, ownership.ErrUnavailable) {
			t.Fatalf("incompatible public table error = %v", err)
		}
		restore()

		adminExec(t, db, "drop shadow primary key", `ALTER TABLE `+quoteIdent(shadow)+`.resource_ownership DROP CONSTRAINT shadow_resource_pk`)
		adminExec(t, db, "add conflicting shadow unique", `ALTER TABLE `+quoteIdent(shadow)+`.resource_ownership ADD CONSTRAINT shadow_tenant_unique UNIQUE (resource_type, tenant_id)`)
		if conflicting, err := ownership.OpenPostgres(context.Background(), ownership.PostgresConfig{DatabaseURL: runtimeDSN}); err != nil {
			t.Fatalf("conflicting shadow unique interfered with public validation: %v", err)
		} else {
			conflicting.Close()
		}
		owner, err = provider.Owner(context.Background(), ownership.ResourceRef{Type: "order", ID: "ord_1"})
		if err != nil || owner != "t_acme" {
			t.Fatalf("shadow changed runtime ownership after restore: %q, %v", owner, err)
		}
	})

	t.Run("PGOPTIONS cannot change search path", func(t *testing.T) {
		t.Setenv("PGOPTIONS", "-c search_path=shadow_m53,public")
		provider, err := ownership.OpenPostgres(context.Background(), ownership.PostgresConfig{DatabaseURL: runtimeDSN})
		if provider != nil || !errors.Is(err, ownership.ErrInvalidConfig) {
			t.Fatalf("OpenPostgres = %v, %v; want ErrInvalidConfig", provider, err)
		}
	})
}
