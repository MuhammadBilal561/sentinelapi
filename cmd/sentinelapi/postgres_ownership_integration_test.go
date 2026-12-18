package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func postgresIntegrationDSNs(t *testing.T) (adminDSN, runtimeDSN string) {
	t.Helper()
	adminDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_ADMIN_DSN")
	runtimeDSN = os.Getenv("SENTINELAPI_POSTGRES_TEST_RUNTIME_DSN")
	if adminDSN == "" && runtimeDSN == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("PostgreSQL integration DSNs are required in CI")
		}
		t.Skip("PostgreSQL integration DSNs are not set")
	}
	if adminDSN == "" || runtimeDSN == "" {
		t.Fatal("both PostgreSQL integration DSNs must be set")
	}
	return adminDSN, runtimeDSN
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
	adminDSN, runtimeDSN := postgresIntegrationDSNs(t)
	db := openIntegrationDB(t, adminDSN)
	applyOwnershipMigration(t, adminDSN)
	var tableComment sql.NullString
	if err := db.QueryRow(`SELECT obj_description('public.resource_ownership'::regclass, 'pg_class')`).Scan(&tableComment); err != nil {
		t.Fatal("cannot read the ownership table comment")
	}
	if !tableComment.Valid || tableComment.String != expectedOwnershipTableComment {
		t.Fatal("ownership table comment does not match the migration")
	}
	runtimeRole := ensureRuntimeRole(t, db, runtimeDSN)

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
		if got := len(f.approvals.ListSummaries()); got != 0 {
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
