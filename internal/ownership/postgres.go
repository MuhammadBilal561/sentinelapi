package ownership

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const ownershipTable = "public.resource_ownership"

const (
	ownerQuery = `SELECT tenant_id FROM ` + ownershipTable + ` WHERE resource_type = $1 AND resource_id = $2`

	defaultMaxOpenConns    = 10
	defaultMaxIdleConns    = 5
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute
	defaultConnectTimeout  = 5 * time.Second
	defaultQueryTimeout    = 5 * time.Second
	maxCAFileBytes         = 1 << 20
)

// postgresEnvVars are the PG* variables pgx v5 merges into connection settings.
// Ambient values are refused so the validated URL is the only connection
// configuration.
var postgresEnvVars = []string{
	"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE",
	"PGAPPNAME", "PGCONNECT_TIMEOUT", "PGSSLMODE", "PGSSLKEY", "PGSSLCERT",
	"PGSSLCERTMODE", "PGSSLSNI", "PGSSLROOTCERT", "PGSSLPASSWORD",
	"PGSSLNEGOTIATION", "PGTARGETSESSIONATTRS", "PGSERVICE", "PGSERVICEFILE",
	"PGTZ", "PGOPTIONS", "PGMINPROTOCOLVERSION", "PGMAXPROTOCOLVERSION",
	"PGCHANNELBINDING", "PGREQUIREAUTH",
}

type rowScanner interface {
	Scan(dest ...any) error
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
}

type sqlQueryer struct {
	db *sql.DB
}

func (q sqlQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	return q.db.QueryRowContext(ctx, query, args...)
}

// PostgresConfig configures the PostgreSQL ownership provider.
type PostgresConfig struct {
	DatabaseURL     string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	ConnectTimeout  time.Duration
	QueryTimeout    time.Duration
}

// PostgresProvider reads authoritative ownership from PostgreSQL. It performs
// no caching and is safe for concurrent use when its *sql.DB is.
type PostgresProvider struct {
	db           *sql.DB
	queryer      queryer
	queryTimeout time.Duration
}

func newPostgresProvider(db *sql.DB, q queryer, queryTimeout time.Duration) *PostgresProvider {
	if queryTimeout <= 0 {
		queryTimeout = defaultQueryTimeout
	}
	return &PostgresProvider{db: db, queryer: q, queryTimeout: queryTimeout}
}

// OpenPostgres validates the connection URL, opens a bounded pool, performs a
// connectivity check and validates the ownership table before returning.
func OpenPostgres(ctx context.Context, cfg PostgresConfig) (*PostgresProvider, error) {
	db, err := openPostgresDB(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return newPostgresProvider(db, sqlQueryer{db: db}, cfg.QueryTimeout), nil
}

// OpenSecurePostgres opens a hardened PostgreSQL pool without applying any
// ownership-specific schema validation.
func OpenSecurePostgres(ctx context.Context, cfg PostgresConfig) (*sql.DB, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if cfg.MaxOpenConns == 0 {
		cfg.MaxOpenConns = defaultMaxOpenConns
	}
	if cfg.MaxIdleConns == 0 {
		cfg.MaxIdleConns = defaultMaxIdleConns
		if cfg.MaxOpenConns > 0 && cfg.MaxIdleConns > cfg.MaxOpenConns {
			cfg.MaxIdleConns = cfg.MaxOpenConns
		}
	}
	if cfg.ConnMaxLifetime == 0 {
		cfg.ConnMaxLifetime = defaultConnMaxLifetime
	}
	if cfg.ConnMaxIdleTime == 0 {
		cfg.ConnMaxIdleTime = defaultConnMaxIdleTime
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if cfg.QueryTimeout == 0 {
		cfg.QueryTimeout = defaultQueryTimeout
	}
	if cfg.MaxOpenConns < 0 || cfg.MaxIdleConns < 0 || cfg.MaxIdleConns > cfg.MaxOpenConns ||
		cfg.ConnMaxLifetime < 0 || cfg.ConnMaxIdleTime < 0 || cfg.ConnectTimeout < 0 || cfg.QueryTimeout < 0 {
		return nil, fmt.Errorf("%w: invalid database pool settings", ErrInvalidConfig)
	}

	connConfig, err := parsePostgresConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*connConfig)
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	connectCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := db.PingContext(connectCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%w: database connection failed", ErrUnavailable)
	}
	return db, nil
}

func openPostgresDB(ctx context.Context, cfg PostgresConfig) (*sql.DB, error) {
	db, err := OpenSecurePostgres(ctx, cfg)
	if err != nil {
		return nil, err
	}
	timeout := cfg.ConnectTimeout
	if timeout == 0 {
		timeout = defaultConnectTimeout
	}
	schemaCtx, schemaCancel := context.WithTimeout(ctx, timeout)
	defer schemaCancel()
	if err := validatePostgresSchema(schemaCtx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%w: ownership schema is unavailable", ErrUnavailable)
	}
	return db, nil
}

func rejectPostgresEnvironment() error {
	for _, name := range postgresEnvVars {
		value, present := os.LookupEnv(name)
		// pgx treats an explicitly present but empty PGSSLCERTMODE specially,
		// so presence alone is refused for it.
		if present && (value != "" || name == "PGSSLCERTMODE") {
			return fmt.Errorf("%w: ambient PostgreSQL environment variables are not allowed", ErrInvalidConfig)
		}
	}
	return nil
}

func parsePostgresConfig(raw string) (*pgx.ConnConfig, error) {
	if err := rejectPostgresEnvironment(); err != nil {
		return nil, err
	}
	if err := validatePostgresDatabaseURL(raw); err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: database URL is invalid", ErrInvalidConfig)
	}
	options := pgx.ParseConfigOptions{}
	options.ConnStringAllowedKeys = []string{
		"host", "port", "database", "user", "password",
		"sslmode", "sslrootcert", "sslcert", "sslkey",
	}
	config, err := pgx.ParseConfigWithOptions(postgresConfigURL(u), options)
	if err != nil {
		return nil, fmt.Errorf("%w: database configuration is invalid", ErrInvalidConfig)
	}

	expectedPort := uint16(5432)
	if text := u.Port(); text != "" {
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%w: database URL port is invalid", ErrInvalidConfig)
		}
		expectedPort = uint16(n)
	}
	username := u.User.Username()
	password, _ := u.User.Password()
	database := strings.TrimPrefix(u.Path, "/")
	host := u.Hostname()
	if config.Host != host || config.Port != expectedPort || config.User != username ||
		config.Password != password || config.Database != database {
		return nil, fmt.Errorf("%w: database configuration is ambiguous", ErrInvalidConfig)
	}

	config.Fallbacks = nil
	switch u.Query()["sslmode"][0] {
	case "disable":
		config.TLSConfig = nil
	case "verify-full":
		roots, err := postgresRootCAs(u)
		if err != nil {
			return nil, err
		}
		config.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            roots,
			ServerName:         host,
			InsecureSkipVerify: false,
		}
	}
	return config, nil
}

// postgresConfigURL supplies explicit internal TLS settings so pgx does not
// discover home-directory certificates. User TLS choices are applied by this
// package after parsing.
func postgresConfigURL(u *url.URL) string {
	copied := *u
	query := copied.Query()
	query.Set("sslcert", "")
	query.Set("sslkey", "")
	if query.Get("sslmode") == "verify-full" {
		query.Set("sslrootcert", "system")
	} else {
		query.Del("sslrootcert")
	}
	copied.RawQuery = query.Encode()
	return copied.String()
}

func postgresRootCAs(u *url.URL) (*x509.CertPool, error) {
	values := u.Query()["sslrootcert"]
	if len(values) == 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			return nil, fmt.Errorf("%w: system root pool is unavailable", ErrInvalidConfig)
		}
		return pool, nil
	}
	data, err := readBoundedFile(values[0], maxCAFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: explicit root certificate is unreadable", ErrInvalidConfig)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%w: explicit root certificate is malformed or empty", ErrInvalidConfig)
	}
	return pool, nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("file is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds its bound")
	}
	return data, nil
}

func validatePostgresDatabaseURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: database URL is required", ErrInvalidConfig)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return fmt.Errorf("%w: database URL is invalid", ErrInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgres" && scheme != "postgresql" {
		return fmt.Errorf("%w: database URL scheme must be postgres or postgresql", ErrInvalidConfig)
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("%w: database URL must not contain a fragment", ErrInvalidConfig)
	}
	if u.User == nil || u.User.Username() == "" {
		return fmt.Errorf("%w: database URL must name an explicit user", ErrInvalidConfig)
	}
	if password, ok := u.User.Password(); !ok || password == "" {
		return fmt.Errorf("%w: database URL must contain an explicit non-empty password", ErrInvalidConfig)
	}
	host := u.Hostname()
	if strings.Contains(u.Host, ",") || strings.Contains(u.Port(), ",") || strings.Contains(host, ",") {
		return fmt.Errorf("%w: database URL must name exactly one host", ErrInvalidConfig)
	}
	database := strings.TrimPrefix(u.Path, "/")
	if database == "" || strings.Contains(database, "/") {
		return fmt.Errorf("%w: database URL must name exactly one database in its path", ErrInvalidConfig)
	}

	query := u.Query()
	allowed := map[string]bool{
		"sslmode": true, "sslrootcert": true,
	}
	for key, values := range query {
		if !allowed[key] || len(values) != 1 || values[0] == "" {
			return fmt.Errorf("%w: database URL contains an unsupported or duplicate parameter", ErrInvalidConfig)
		}
	}
	modes := query["sslmode"]
	if len(modes) != 1 {
		return fmt.Errorf("%w: database URL must specify exactly one sslmode", ErrInvalidConfig)
	}
	switch modes[0] {
	case "verify-full":
		return nil
	case "disable":
		if _, present := query["sslrootcert"]; present {
			return fmt.Errorf("%w: sslrootcert is not allowed with sslmode=disable", ErrInvalidConfig)
		}
		if !isLoopbackDatabaseHost(host) {
			return fmt.Errorf("%w: sslmode=disable is allowed only for a literal loopback IP", ErrInvalidConfig)
		}
		return nil
	default:
		return fmt.Errorf("%w: sslmode must be verify-full, or disable for a literal loopback IP", ErrInvalidConfig)
	}
}

func isLoopbackDatabaseHost(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func validatePostgresSchema(ctx context.Context, db *sql.DB) error {
	var oid, relkind string
	err := db.QueryRowContext(ctx, `SELECT c.oid::text, c.relkind::text
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relname = 'resource_ownership'`).Scan(&oid, &relkind)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("ownership table not found")
	}
	if err != nil {
		return err
	}
	if relkind != "r" && relkind != "p" {
		return errors.New("ownership relation is not a table")
	}

	rows, err := db.QueryContext(ctx, `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull
		FROM pg_catalog.pg_attribute a
		WHERE a.attrelid = $1::oid AND a.attnum > 0 AND NOT a.attisdropped`, oid)
	if err != nil {
		return err
	}
	type column struct {
		dataType string
		notNull  bool
	}
	expected := map[string]column{
		"resource_type": {"text", true},
		"resource_id":   {"text", true},
		"tenant_id":     {"text", true},
		"updated_at":    {"timestamp with time zone", true},
	}
	found := map[string]column{}
	for rows.Next() {
		var name string
		var col column
		if err := rows.Scan(&name, &col.dataType, &col.notNull); err != nil {
			rows.Close()
			return err
		}
		found[name] = col
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name, want := range expected {
		if found[name] != want {
			return errors.New("missing or invalid ownership column")
		}
	}

	rows, err = db.QueryContext(ctx, `SELECT i.indexrelid::text, i.indisunique, i.indisvalid, i.indisready, a.attname
		FROM pg_catalog.pg_index i
		JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON k.ord <= i.indnkeyatts
		JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
		WHERE i.indrelid = $1::oid AND i.indpred IS NULL AND i.indexprs IS NULL
		ORDER BY i.indexrelid, k.ord`, oid)
	if err != nil {
		return err
	}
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
			rows.Close()
			return err
		}
		idx := indexes[name]
		if idx == nil {
			idx = &index{unique: unique, valid: valid, ready: ready, columns: map[string]bool{}}
			indexes[name] = idx
		}
		idx.columns[column] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, idx := range indexes {
		if idx.unique && idx.valid && idx.ready && len(idx.columns) == 2 &&
			idx.columns["resource_type"] && idx.columns["resource_id"] {
			probe, err := db.QueryContext(ctx, `SELECT resource_type, resource_id, tenant_id, updated_at FROM public.resource_ownership LIMIT 0`)
			if err != nil {
				return err
			}
			return probe.Close()
		}
	}
	return errors.New("ownership table has no exact unique resource constraint")
}

// Owner queries PostgreSQL on every call. There is no cache.
func (p *PostgresProvider) Owner(ctx context.Context, resource ResourceRef) (string, error) {
	if p == nil || p.queryer == nil {
		return "", ErrUnavailable
	}
	if ctx == nil {
		return "", fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if !ValidResourceType(resource.Type) || !ValidResourceID(resource.ID) {
		return "", ErrNotFound
	}
	queryCtx := ctx
	cancel := func() {}
	if p.queryTimeout > 0 {
		queryCtx, cancel = context.WithTimeout(ctx, p.queryTimeout)
	}
	defer cancel()

	var owner string
	err := p.queryer.QueryRowContext(queryCtx, ownerQuery, resource.Type, resource.ID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		if queryErr := queryCtx.Err(); queryErr != nil {
			return "", fmt.Errorf("%w: %w", ErrUnavailable, queryErr)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return "", ErrUnavailable
	}
	if !ValidTenantID(owner) {
		return "", ErrUnavailable
	}
	return owner, nil
}

// PingContext checks the runtime connection pool without exposing driver
// details.
func (p *PostgresProvider) PingContext(ctx context.Context) error {
	if p == nil || p.db == nil {
		return ErrUnavailable
	}
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := p.db.PingContext(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Close closes the connection pool. It is safe on a nil provider.
func (p *PostgresProvider) Close() error {
	if p == nil || p.db == nil {
		return nil
	}
	if err := p.db.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}
