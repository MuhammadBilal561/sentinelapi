// Package persistence implements durable PostgreSQL storage for approvals and
// the hash-chained audit ledger.
package persistence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
)

const defaultTimeout = 5 * time.Second

// ErrUnavailable means durable persistence could not be used.
var ErrUnavailable = errors.New("persistence: unavailable")

// Store is one PostgreSQL-backed approval and audit repository. It implements
// both approval.Store and audit.Backend.
type Store struct {
	db      *sql.DB
	timeout time.Duration
}

// NewPostgresStore opens the hardened PostgreSQL connection, validates the
// durable schema and verifies the complete audit chain.
func NewPostgresStore(ctx context.Context, cfg ownership.PostgresConfig) (*Store, error) {
	store, _, err := NewPostgresStoreWithStartupTimeouts(ctx, cfg, PostgresStartupTimeouts{})
	return store, err
}

// NewPostgresStoreWithStartupTimeouts opens the durable store using independent
// schema-validation and audit-verification deadlines.
func NewPostgresStoreWithStartupTimeouts(ctx context.Context, cfg ownership.PostgresConfig, timeouts PostgresStartupTimeouts) (*Store, StartupReport, error) {
	var report StartupReport
	timeouts, err := timeouts.normalized()
	if err != nil {
		return nil, report, err
	}
	db, err := ownership.OpenSecurePostgres(ctx, cfg)
	if err != nil {
		return nil, report, err
	}
	timeout := cfg.QueryTimeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	s := &Store{db: db, timeout: timeout}

	schemaDuration, schemaResult, err := runStartupPhase(ctx, timeouts.SchemaValidation, s.validateSchema)
	report.SchemaDuration = schemaDuration
	if err != nil {
		_ = db.Close()
		return nil, report, &StartupError{Phase: StartupPhaseSchema, Result: schemaResult, Duration: schemaDuration}
	}

	var verified uint64
	verifyDuration, verifyResult, err := runStartupPhase(ctx, timeouts.AuditVerification, func(phaseCtx context.Context) error {
		count, err := s.verifyStartupContext(phaseCtx)
		if err == nil {
			verified = count
		}
		return err
	})
	report.VerifyDuration = verifyDuration
	report.VerifiedRecords = verified
	if err != nil {
		_ = db.Close()
		return nil, report, &StartupError{Phase: StartupPhaseAudit, Result: verifyResult, Duration: verifyDuration}
	}
	return s, report, nil
}

// Available reports whether the store has a database.
func (s *Store) Available() bool { return s != nil && s.db != nil }

// PingContext checks the runtime connection pool without exposing driver
// details.
func (s *Store) PingContext(ctx context.Context) error {
	if s == nil || s.db == nil {
		return ErrUnavailable
	}
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := s.db.PingContext(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Close closes the connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) operationContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s == nil || s.db == nil {
		return nil, nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, nil, fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	queryCtx, cancel := context.WithTimeout(ctx, s.timeout)
	return queryCtx, cancel, nil
}

func dbError(ctx context.Context, err error) error {
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: %w", ErrUnavailable, ctxErr)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ErrUnavailable
}

func (s *Store) withTx(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	opCtx, cancel, err := s.operationContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	tx, err := s.db.BeginTx(opCtx, nil)
	if err != nil {
		return dbError(opCtx, err)
	}
	if err := fn(opCtx, tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return dbError(opCtx, err)
	}
	return nil
}

type columnSpec struct {
	dataType string
	notNull  bool
}

type indexSpec struct {
	unique  bool
	columns []string
}

type triggerSpec struct {
	function string
	typeMask int64
}

type tableSpec struct {
	columns          map[string]columnSpec
	indexes          []indexSpec
	checks           map[string][]string
	checkExpressions map[string]string
	triggers         map[string]triggerSpec
}

var durableTables = map[string]tableSpec{
	"approval_records": {
		columns: map[string]columnSpec{
			"id": {"text", true}, "status": {"text", true}, "agent_id": {"text", true},
			"tool_name": {"text", true}, "tool_version": {"integer", true},
			"tool_risk": {"text", true}, "tool_executor": {"text", true},
			"fingerprint": {"text", true}, "binding_fingerprint": {"text", false},
			"review_data": {"jsonb", false},
			"created_at":  {"timestamp with time zone", true},
			"expires_at":  {"timestamp with time zone", true},
			"reviewer_id": {"text", true},
			"consumed_at": {"timestamp with time zone", false},
		},
		indexes: []indexSpec{
			{unique: true, columns: []string{"id"}},
			{columns: []string{"status"}},
			{columns: []string{"agent_id", "tool_name"}},
			{columns: []string{"created_at", "id"}},
		},
		checks: map[string][]string{
			"approval_records_state_ck":               {"status", "reviewer_id", "consumed_at", "created_at", "expires_at"},
			"approval_records_binding_fingerprint_ck": {"binding_fingerprint"},
		},
		checkExpressions: map[string]string{
			// PostgreSQL 17 is pinned in CI. Whitespace is normalized, but every
			// operator, parenthesis, cast and literal is significant.
			"approval_records_binding_fingerprint_ck": `((binding_fingerprint IS NULL) OR (binding_fingerprint ~ '^sha256:[0-9a-f]{64}$'::text))`,
		},
	},
	"audit_events": {
		columns: map[string]columnSpec{
			"sequence": {"bigint", true}, "at": {"timestamp with time zone", true},
			"type": {"text", true}, "approval_id": {"text", true},
			"agent_id": {"text", true}, "tool_name": {"text", true},
			"action_fingerprint": {"text", true}, "reviewer_id": {"text", true},
			"reason_code": {"text", true}, "previous_hash": {"text", true},
			"hash": {"text", true}, "format_version": {"smallint", true},
			"tenant_id": {"text", false},
		},
		checks: map[string][]string{
			"audit_events_format_version_ck": {"format_version"},
			"audit_events_tenant_id_ck":      {"tenant_id"},
			"audit_events_v2_tenant_ck":      {"format_version", "tenant_id"},
		},
		triggers: map[string]triggerSpec{
			"audit_event_version_guard": {function: "audit_event_version_guard", typeMask: 1 | 2 | 4},
		},
		indexes: []indexSpec{
			{unique: true, columns: []string{"sequence"}},
			{columns: []string{"approval_id"}},
			{columns: []string{"type"}},
		},
	},
	"audit_chain_head": {
		columns: map[string]columnSpec{
			"id": {"integer", true}, "sequence": {"bigint", true},
			"hash": {"text", true}, "updated_at": {"timestamp with time zone", true},
			"format_version": {"smallint", true},
		},
		indexes: []indexSpec{{unique: true, columns: []string{"id"}}},
		checks: map[string][]string{
			"audit_chain_head_format_version_ck": {"format_version"},
		},
		triggers: map[string]triggerSpec{
			"audit_head_version_guard": {function: "audit_head_version_guard", typeMask: 1 | 2 | 16},
		},
	},
}

func (s *Store) validateSchema(ctx context.Context) error {
	for name, spec := range durableTables {
		oid, err := relationOID(ctx, s.db, "public", name)
		if err != nil {
			return err
		}
		if err := validateColumns(ctx, s.db, oid, spec.columns); err != nil {
			return err
		}
		if err := validateIndexes(ctx, s.db, oid, spec.indexes); err != nil {
			return err
		}
		if err := validateChecks(ctx, s.db, oid, spec.checks, spec.checkExpressions); err != nil {
			return err
		}
		if err := validateTriggers(ctx, s.db, oid, spec.triggers); err != nil {
			return err
		}
	}
	return nil
}

func relationOID(ctx context.Context, db *sql.DB, schema, name string) (string, error) {
	var oid, relkind string
	err := db.QueryRowContext(ctx, `SELECT c.oid::text, c.relkind::text
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = $2`, schema, name).Scan(&oid, &relkind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", dbError(ctx, err)
	}
	if relkind != "r" && relkind != "p" {
		return "", ErrUnavailable
	}
	return oid, nil
}

func validateColumns(ctx context.Context, db *sql.DB, oid string, expected map[string]columnSpec) error {
	rows, err := db.QueryContext(ctx, `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull
		FROM pg_catalog.pg_attribute a
		WHERE a.attrelid = $1::oid AND a.attnum > 0 AND NOT a.attisdropped`, oid)
	if err != nil {
		return dbError(ctx, err)
	}
	defer rows.Close()
	found := map[string]columnSpec{}
	for rows.Next() {
		var name, dataType string
		var notNull bool
		if err := rows.Scan(&name, &dataType, &notNull); err != nil {
			return dbError(ctx, err)
		}
		found[name] = columnSpec{dataType: dataType, notNull: notNull}
	}
	if err := rows.Err(); err != nil {
		return dbError(ctx, err)
	}
	if len(found) != len(expected) {
		return ErrUnavailable
	}
	for name, want := range expected {
		if found[name] != want {
			return ErrUnavailable
		}
	}
	return nil
}

func validateIndexes(ctx context.Context, db *sql.DB, oid string, expected []indexSpec) error {
	rows, err := db.QueryContext(ctx, `SELECT i.indexrelid::text, i.indisunique, i.indisvalid, i.indisready, a.attname
		FROM pg_catalog.pg_index i
		JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON k.ord <= i.indnkeyatts
		JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
		WHERE i.indrelid = $1::oid AND i.indpred IS NULL AND i.indexprs IS NULL
		ORDER BY i.indexrelid, k.ord`, oid)
	if err != nil {
		return dbError(ctx, err)
	}
	defer rows.Close()
	type index struct {
		unique  bool
		valid   bool
		ready   bool
		columns map[string]bool
	}
	indexes := map[string]*index{}
	for rows.Next() {
		var name, column string
		var unique, valid, ready bool
		if err := rows.Scan(&name, &unique, &valid, &ready, &column); err != nil {
			return dbError(ctx, err)
		}
		idx := indexes[name]
		if idx == nil {
			idx = &index{unique: unique, valid: valid, ready: ready, columns: map[string]bool{}}
			indexes[name] = idx
		}
		idx.columns[column] = true
	}
	if err := rows.Err(); err != nil {
		return dbError(ctx, err)
	}
	for _, want := range expected {
		matched := false
		for _, idx := range indexes {
			if !idx.valid || !idx.ready || len(idx.columns) != len(want.columns) {
				continue
			}
			if want.unique && !idx.unique {
				continue
			}
			all := true
			for _, column := range want.columns {
				if !idx.columns[column] {
					all = false
					break
				}
			}
			if all {
				matched = true
				break
			}
		}
		if !matched {
			return ErrUnavailable
		}
	}
	return nil
}

func validateChecks(ctx context.Context, db *sql.DB, oid string, expected map[string][]string, expressions map[string]string) error {
	for name, wantColumns := range expected {
		var count int
		if err := db.QueryRowContext(ctx,
			`SELECT count(*) FROM pg_catalog.pg_constraint
			 WHERE conrelid = $1::oid AND conname = $2 AND contype = 'c'`, oid, name).Scan(&count); err != nil {
			return dbError(ctx, err)
		}
		if count != 1 {
			return ErrUnavailable
		}
		var validated bool
		var expression string
		err := db.QueryRowContext(ctx,
			`SELECT convalidated, pg_get_expr(conbin, conrelid) FROM pg_catalog.pg_constraint
			 WHERE conrelid = $1::oid AND conname = $2 AND contype = 'c'`, oid, name).Scan(&validated, &expression)
		if err != nil {
			return dbError(ctx, err)
		}
		if !validated {
			return ErrUnavailable
		}
		rows, err := db.QueryContext(ctx,
			`SELECT a.attname
			 FROM pg_catalog.pg_constraint c
			 JOIN LATERAL unnest(c.conkey) AS k(attnum) ON true
			 JOIN pg_catalog.pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
			 WHERE c.conrelid = $1::oid AND c.conname = $2 AND c.contype = 'c'`, oid, name)
		if err != nil {
			return dbError(ctx, err)
		}
		found := map[string]bool{}
		for rows.Next() {
			var column string
			if err := rows.Scan(&column); err != nil {
				rows.Close()
				return dbError(ctx, err)
			}
			found[column] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return dbError(ctx, err)
		}
		if err := rows.Close(); err != nil {
			return dbError(ctx, err)
		}
		if len(found) != len(wantColumns) {
			return ErrUnavailable
		}
		for _, column := range wantColumns {
			if !found[column] {
				return ErrUnavailable
			}
		}
		if want, ok := expressions[name]; ok && normalizeSQLWhitespace(expression) != normalizeSQLWhitespace(want) {
			return ErrUnavailable
		}
	}
	return nil
}

// normalizeSQLWhitespace collapses whitespace outside single-quoted literals.
// It never removes parentheses, casts, operators or literal contents.
func normalizeSQLWhitespace(s string) string {
	var out []byte
	inQuote := false
	space := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			out = append(out, c)
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					out = append(out, s[i+1])
					i++
				} else {
					inQuote = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			if space && len(out) > 0 {
				out = append(out, ' ')
			}
			space = false
			out = append(out, c)
			inQuote = true
		case ' ', '\t', '\r', '\n':
			space = true
		default:
			if space && len(out) > 0 {
				out = append(out, ' ')
			}
			space = false
			out = append(out, c)
		}
	}
	return string(out)
}

func validateTriggers(ctx context.Context, db *sql.DB, oid string, expected map[string]triggerSpec) error {
	if len(expected) == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, `SELECT t.tgname, p.proname, t.tgenabled::text, t.tgtype::bigint
		FROM pg_catalog.pg_trigger t
		JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
		WHERE t.tgrelid = $1::oid AND NOT t.tgisinternal`, oid)
	if err != nil {
		return dbError(ctx, err)
	}
	defer rows.Close()
	type foundTrigger struct {
		function string
		enabled  string
		typeMask int64
		count    int
	}
	found := map[string]*foundTrigger{}
	for rows.Next() {
		var name, function, enabled string
		var typeMask int64
		if err := rows.Scan(&name, &function, &enabled, &typeMask); err != nil {
			return dbError(ctx, err)
		}
		entry := found[name]
		if entry == nil {
			entry = &foundTrigger{}
			found[name] = entry
		}
		entry.function = function
		entry.enabled = enabled
		entry.typeMask = typeMask
		entry.count++
	}
	if err := rows.Err(); err != nil {
		return dbError(ctx, err)
	}
	for name, want := range expected {
		got := found[name]
		if got == nil || got.count != 1 || got.enabled != "O" || got.function != want.function || got.typeMask != want.typeMask {
			return ErrUnavailable
		}
	}
	return nil
}
