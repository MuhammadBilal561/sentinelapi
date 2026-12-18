package ownership

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type rowScannerFunc func(dest ...any) error

func (f rowScannerFunc) Scan(dest ...any) error { return f(dest...) }

type fakeQueryer struct {
	mu    sync.Mutex
	calls int
	query string
	args  []any
	scan  func(ctx context.Context, dest ...any) error
}

func (q *fakeQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	q.mu.Lock()
	q.calls++
	q.query = query
	q.args = append([]any(nil), args...)
	scan := q.scan
	q.mu.Unlock()
	return rowScannerFunc(func(dest ...any) error { return scan(ctx, dest...) })
}

func (q *fakeQueryer) Calls() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.calls
}

func (q *fakeQueryer) Last() (string, []any) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.query, append([]any(nil), q.args...)
}

func ownerScan(owner string, err error) func(context.Context, ...any) error {
	return func(_ context.Context, dest ...any) error {
		if err != nil {
			return err
		}
		*(dest[0].(*string)) = owner
		return nil
	}
}

func TestPostgresOwnerLookup(t *testing.T) {
	cases := []struct {
		name    string
		ref     ResourceRef
		scan    func(context.Context, ...any) error
		want    string
		wantErr error
		isErr   error
	}{
		{name: "success", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("t_demo", nil), want: "t_demo"},
		{name: "different owner", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("t_other", nil), want: "t_other"},
		{name: "missing", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("", sql.ErrNoRows), wantErr: ErrNotFound},
		{name: "empty owner", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("", nil), wantErr: ErrUnavailable},
		{name: "malformed owner", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("not-a-tenant", nil), wantErr: ErrUnavailable},
		{name: "database error", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("", errors.New("database secret detail")), wantErr: ErrUnavailable},
		{name: "context cancellation from query", ref: ResourceRef{Type: "order", ID: "ord_1"}, scan: ownerScan("", context.Canceled), wantErr: ErrUnavailable, isErr: context.Canceled},
		{name: "invalid type", ref: ResourceRef{Type: "Bad Type", ID: "ord_1"}, scan: ownerScan("t_demo", nil), wantErr: ErrNotFound},
		{name: "invalid id", ref: ResourceRef{Type: "order", ID: "bad id"}, scan: ownerScan("t_demo", nil), wantErr: ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := &fakeQueryer{scan: tc.scan}
			p := newPostgresProvider(nil, q, defaultQueryTimeout)
			got, err := p.Owner(context.Background(), tc.ref)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				if tc.isErr != nil && !errors.Is(err, tc.isErr) {
					t.Fatalf("error = %v, want wrapped %v", err, tc.isErr)
				}
				if strings.Contains(err.Error(), "database secret detail") {
					t.Fatalf("error exposed database detail: %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Owner = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestPostgresOwnerUsesParameterizedExactQuery(t *testing.T) {
	q := &fakeQueryer{scan: ownerScan("t_demo", nil)}
	p := newPostgresProvider(nil, q, defaultQueryTimeout)
	if _, err := p.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); err != nil {
		t.Fatal(err)
	}
	query, args := q.Last()
	if query != ownerQuery {
		t.Fatalf("query = %q", query)
	}
	if len(args) != 2 || args[0] != "order" || args[1] != "ord_1" {
		t.Fatalf("args = %#v", args)
	}
	for _, ref := range []ResourceRef{{Type: "order;DROP TABLE resource_ownership", ID: "ord_1"}, {Type: "order", ID: "ord_1' OR 1=1"}} {
		q := &fakeQueryer{scan: ownerScan("t_demo", nil)}
		p := newPostgresProvider(nil, q, defaultQueryTimeout)
		if _, err := p.Owner(context.Background(), ref); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%+v error = %v, want ErrNotFound", ref, err)
		}
		if q.Calls() != 0 {
			t.Fatalf("invalid reference reached the query: %+v", ref)
		}
	}
}

func TestPostgresOwnerHonorsContextAndTimeout(t *testing.T) {
	q := &fakeQueryer{scan: ownerScan("t_demo", nil)}
	p := newPostgresProvider(nil, q, defaultQueryTimeout)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Owner(ctx, ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
	if q.Calls() != 0 {
		t.Fatal("a canceled request reached the database")
	}

	timed := &fakeQueryer{scan: func(ctx context.Context, dest ...any) error {
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("query context has no deadline")
		}
		return context.DeadlineExceeded
	}}
	p = newPostgresProvider(nil, timed, time.Nanosecond)
	if _, err := p.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
}

func TestPostgresOwnerFailsClosedWithoutProvider(t *testing.T) {
	var nilProvider *PostgresProvider
	if _, err := nilProvider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil provider error = %v", err)
	}
	p := newPostgresProvider(nil, nil, defaultQueryTimeout)
	if _, err := p.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil queryer error = %v", err)
	}
	q := &fakeQueryer{scan: ownerScan("t_demo", nil)}
	p = newPostgresProvider(nil, q, defaultQueryTimeout)
	if _, err := p.Owner(nil, ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil context error = %v", err)
	}
}

func TestPostgresOwnerConcurrentReads(t *testing.T) {
	q := &fakeQueryer{scan: ownerScan("t_demo", nil)}
	p := newPostgresProvider(nil, q, defaultQueryTimeout)
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			owner, err := p.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"})
			if err != nil || owner != "t_demo" {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Owner error = %v", err)
	}
	if q.Calls() != workers {
		t.Fatalf("query calls = %d, want %d", q.Calls(), workers)
	}
}

func TestPostgresPoolCloses(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://127.0.0.1:1/db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	p := newPostgresProvider(db, sqlQueryer{db: db}, defaultQueryTimeout)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Owner after Close error = %v", err)
	}
	var nilProvider *PostgresProvider
	if err := nilProvider.Close(); err != nil {
		t.Fatalf("nil Close = %v", err)
	}
}

func TestValidatePostgresDatabaseURL(t *testing.T) {
	valid := []string{
		"postgres://user:pass@127.0.0.1:5432/db?sslmode=disable",
		"postgresql://user:pass@localhost/db?sslmode=verify-full",
		"postgres://user:pass@[::1]:5432/db?sslmode=disable",
		"postgres://user:pass@db.example.com/db?sslmode=verify-full",
	}
	for _, raw := range valid {
		if err := validatePostgresDatabaseURL(raw); err != nil {
			t.Errorf("valid URL rejected: %v", err)
		}
	}
	invalid := []string{
		"",
		"mysql://user:pass@db/db?sslmode=verify-full",
		"postgres:///db?sslmode=disable",
		"postgres://:5432/db?sslmode=verify-full",
		"postgres://user:pass@db/db",
		"postgres://user:pass@db/db?sslmode=prefer",
		"postgres://user:pass@db/db?sslmode=require",
		"postgres://user:pass@db/db?sslmode=verify-ca",
		"postgres://user:pass@db.example.com/db?sslmode=disable",
		"postgres://user:pass@localhost/db?sslmode=disable",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&sslmode=verify-full",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&host=db.example.com",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&port=5433",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&servicefile=remote.conf",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&ssl=true",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&sslrootcert=ca.pem",
		"postgres://user:pass@127.0.0.1/db?sslmode=verify-full&sslcert=cert.pem",
		"postgres://user:pass@127.0.0.1/db?sslmode=verify-full&sslkey=key.pem",
		"postgres://user:pass@127.0.0.1/db?sslmode=verify-full&sslpassword=secret",
		"postgres://user:pass@127.0.0.1?sslmode=disable",
		"postgres://127.0.0.1/db?sslmode=disable",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&options=-csearch_path%3Dshadow",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&%6Fptions=-csearch_path%3Dshadow",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&search_path=shadow",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&dbname=other",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&database=other",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&target_session_attrs=read-only",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&application_name=test",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&sslrootcert=a&sslrootcert=b",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&host=a&host=b",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable&database=a&database=b",
		"postgres://user:pass@127.0.0.1:5432,127.0.0.2:5432/db?sslmode=disable",
		"postgres://user:pass@db1.example.com,db2.example.com/db?sslmode=verify-full",
		"postgres://user:pass@127.0.0.1/db?sslmode=disable#fragment",
	}
	for i, raw := range invalid {
		if err := validatePostgresDatabaseURL(raw); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("invalid URL case %d error = %v, want ErrInvalidConfig", i, err)
		}
	}
}

func clearPostgresEnv(t *testing.T) {
	t.Helper()
	for _, name := range postgresEnvVars {
		if name == "PGSSLCERTMODE" {
			old, present := os.LookupEnv(name)
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if present {
					_ = os.Setenv(name, old)
				}
			})
			continue
		}
		t.Setenv(name, "")
	}
}

func TestOpenPostgresRejectsUnsafeConnectionParameters(t *testing.T) {
	clearPostgresEnv(t)
	for _, tc := range []struct {
		name string
		dsn  string
	}{
		{"options", "postgres://user:pass@127.0.0.1/db?sslmode=disable&options=-csearch_path%3Dshadow"},
		{"search path", "postgres://user:pass@127.0.0.1/db?sslmode=disable&search_path=shadow"},
		{"dbname", "postgres://user:pass@127.0.0.1/db?sslmode=disable&dbname=other"},
		{"database", "postgres://user:pass@127.0.0.1/db?sslmode=disable&database=other"},
		{"target session attrs", "postgres://user:pass@127.0.0.1/db?sslmode=disable&target_session_attrs=read-only"},
		{"multi host", "postgres://user:pass@127.0.0.1:5432,127.0.0.2:5432/db?sslmode=disable"},
		{"missing database", "postgres://user:pass@127.0.0.1?sslmode=disable"},
		{"duplicate ssl parameter", "postgres://user:pass@127.0.0.1/db?sslmode=disable&sslrootcert=a&sslrootcert=b"},
		{"duplicate database parameter", "postgres://user:pass@127.0.0.1/db?sslmode=disable&database=a&database=b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider, err := OpenPostgres(context.Background(), PostgresConfig{DatabaseURL: tc.dsn})
			if provider != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("OpenPostgres = %v, %v; want ErrInvalidConfig", provider, err)
			}
		})
	}
}

func TestOpenPostgresRejectsAmbientPostgresEnvironment(t *testing.T) {
	const dsn = "postgres://user:pass@127.0.0.1:5432/db?sslmode=disable"
	for _, name := range postgresEnvVars {
		t.Run(name, func(t *testing.T) {
			clearPostgresEnv(t)
			const secret = "ambient-secret-value"
			t.Setenv(name, secret)
			provider, err := OpenPostgres(context.Background(), PostgresConfig{DatabaseURL: dsn})
			if provider != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("OpenPostgres = %v, %v; want ErrInvalidConfig", provider, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error exposed an environment value: %v", err)
			}
		})
	}
}

func isolatePostgresHome(t *testing.T) string {
	t.Helper()
	clearPostgresEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	return home
}

func TestPostgresRequiresExplicitPassword(t *testing.T) {
	clearPostgresEnv(t)
	for name, dsn := range map[string]string{
		"missing": "postgres://user@127.0.0.1:1/db?sslmode=disable",
		"empty":   "postgres://user:@127.0.0.1:1/db?sslmode=disable",
	} {
		t.Run(name, func(t *testing.T) {
			provider, err := OpenPostgres(context.Background(), PostgresConfig{DatabaseURL: dsn, ConnectTimeout: time.Millisecond})
			if provider != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("OpenPostgres = %v, %v; want ErrInvalidConfig", provider, err)
			}
			if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "postgres://") {
				t.Fatalf("error exposed the connection URL: %v", err)
			}
		})
	}
}

func TestParsePostgresConfigRetainsValidatedFields(t *testing.T) {
	isolatePostgresHome(t)
	cfg, err := parsePostgresConfig("postgres://user:s%40cret@127.0.0.1:6543/db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 6543 || cfg.User != "user" || cfg.Password != "s@cret" || cfg.Database != "db" {
		t.Fatal("the parsed configuration does not match the validated URL")
	}
	if cfg.TLSConfig != nil {
		t.Fatal("sslmode=disable produced a TLS configuration")
	}

	secure, err := parsePostgresConfig("postgres://user:secret@db.example.com:5432/db?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if secure.TLSConfig == nil || secure.TLSConfig.InsecureSkipVerify || secure.TLSConfig.ServerName != "db.example.com" {
		t.Fatal("verify-full did not produce certificate and hostname verification")
	}
	if secure.TLSConfig.MinVersion < tls.VersionTLS12 || secure.TLSConfig.RootCAs == nil ||
		len(secure.TLSConfig.Certificates) != 0 || secure.TLSConfig.GetClientCertificate != nil {
		t.Fatal("verify-full TLS configuration is incomplete or retains implicit client certificates")
	}
}

func testCAPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentinelapi-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert.RawSubject
}

func TestHomeDirectoryTLSCertificatesAreIgnored(t *testing.T) {
	home := isolatePostgresHome(t)
	for _, dir := range []string{filepath.Join(home, ".postgresql"), filepath.Join(home, "postgresql")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"root.crt", "postgresql.crt", "postgresql.key"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("not a certificate"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg, err := parsePostgresConfig("postgres://user:secret@db.example.com/db?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig == nil || len(cfg.TLSConfig.Certificates) != 0 || cfg.TLSConfig.GetClientCertificate != nil {
		t.Fatal("home-directory client certificates were retained")
	}
	system, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TLSConfig.RootCAs.Equal(system) {
		t.Fatal("home-directory root certificate changed the trust pool")
	}
}

func TestExplicitRootCertificateIsUsed(t *testing.T) {
	isolatePostgresHome(t)
	caPEM, subject := testCAPEM(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parsePostgresConfig("postgres://user:secret@db.example.com/db?sslmode=verify-full&sslrootcert=" + url.QueryEscape(path))
	if err != nil {
		t.Fatal(err)
	}
	subjects := cfg.TLSConfig.RootCAs.Subjects()
	if len(subjects) != 1 || !bytes.Equal(subjects[0], subject) {
		t.Fatal("the explicit root certificate was not the sole trust anchor")
	}
}

func TestInvalidExplicitRootCertificateFailsClosed(t *testing.T) {
	isolatePostgresHome(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(malformed, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing": filepath.Join(dir, "missing.pem"),
		"empty":   empty,
		"bad":     malformed,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePostgresConfig("postgres://user:secret@db.example.com/db?sslmode=verify-full&sslrootcert=" + url.QueryEscape(path))
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestImplicitPassfileCannotProvideAuthentication(t *testing.T) {
	home := isolatePostgresHome(t)
	if err := os.MkdirAll(filepath.Join(home, "postgresql"), 0o700); err != nil {
		t.Fatal(err)
	}
	entry := []byte("127.0.0.1:5432:db:user:implicit-secret\n")
	if err := os.WriteFile(filepath.Join(home, ".pgpass"), entry, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "postgresql", "pgpass.conf"), entry, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := parsePostgresConfig("postgres://user:explicit-secret@127.0.0.1:5432/db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != "explicit-secret" {
		t.Fatal("the implicit passfile changed the explicit password")
	}
	if _, err := parsePostgresConfig("postgres://user@127.0.0.1:5432/db?sslmode=disable"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("a missing URL password was accepted from an implicit passfile")
	}
}

func TestOpenPostgresConnectionFailure(t *testing.T) {
	clearPostgresEnv(t)
	provider, err := OpenPostgres(context.Background(), PostgresConfig{
		DatabaseURL:    "postgres://user:password@127.0.0.1:1/db?sslmode=disable",
		ConnectTimeout: 200 * time.Millisecond,
	})
	if provider != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("OpenPostgres = %v, %v; want ErrUnavailable", provider, err)
	}
	if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("connection error exposed the database URL: %v", err)
	}
}
