package ownership

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeAdminQueryer struct {
	queryCalls int
	execCalls  int
	query      string
	args       []any
	scan       func(ctx context.Context, dest ...any) error
	execResult sql.Result
	execErr    error
}

func (f *fakeAdminQueryer) QueryRowContext(ctx context.Context, query string, args ...any) rowScanner {
	f.queryCalls++
	f.query = query
	f.args = append([]any(nil), args...)
	return rowScannerFunc(func(dest ...any) error { return f.scan(ctx, dest...) })
}

func (f *fakeAdminQueryer) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	f.execCalls++
	f.query = query
	f.args = append([]any(nil), args...)
	if f.execErr != nil {
		return nil, f.execErr
	}
	return f.execResult, nil
}

type fakeResult int64

func (r fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r fakeResult) RowsAffected() (int64, error) { return int64(r), nil }

func recordScan(tenant string, at time.Time) func(context.Context, ...any) error {
	return func(_ context.Context, dest ...any) error {
		*(dest[0].(*string)) = "order"
		*(dest[1].(*string)) = "ord_1"
		*(dest[2].(*string)) = tenant
		*(dest[3].(*time.Time)) = at
		return nil
	}
}

func testRecordTime() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func TestAdminCreateIsInsertOnly(t *testing.T) {
	at := testRecordTime()
	q := &fakeAdminQueryer{scan: recordScan("t_acme", at)}
	store := newAdminStore(nil, q, time.Second)
	record, err := store.Create(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_acme")
	if err != nil || record.TenantID != "t_acme" || !record.UpdatedAt.Equal(at) {
		t.Fatalf("Create = %+v, %v", record, err)
	}
	if !strings.Contains(q.query, "INSERT INTO public.resource_ownership") || !strings.Contains(q.query, "ON CONFLICT") {
		t.Fatalf("query = %q", q.query)
	}
	if len(q.args) != 3 || q.args[0] != "order" || q.args[1] != "ord_1" || q.args[2] != "t_acme" {
		t.Fatalf("args = %#v", q.args)
	}

	q = &fakeAdminQueryer{scan: func(context.Context, ...any) error { return sql.ErrNoRows }}
	store = newAdminStore(nil, q, time.Second)
	if _, err := store.Create(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_acme"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate Create error = %v", err)
	}
}

func TestAdminGet(t *testing.T) {
	at := testRecordTime()
	q := &fakeAdminQueryer{scan: recordScan("t_acme", at)}
	store := newAdminStore(nil, q, time.Second)
	record, err := store.Get(context.Background(), ResourceRef{Type: "order", ID: "ord_1"})
	if err != nil || record.TenantID != "t_acme" {
		t.Fatalf("Get = %+v, %v", record, err)
	}
	if q.query != getOwnershipSQL || len(q.args) != 2 {
		t.Fatalf("query/args = %q %#v", q.query, q.args)
	}

	q = &fakeAdminQueryer{scan: func(context.Context, ...any) error { return sql.ErrNoRows }}
	store = newAdminStore(nil, q, time.Second)
	if _, err := store.Get(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get error = %v", err)
	}
}

func TestAdminTransferIsConditional(t *testing.T) {
	at := testRecordTime()
	q := &fakeAdminQueryer{scan: recordScan("t_new", at)}
	store := newAdminStore(nil, q, time.Second)
	record, err := store.Transfer(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_old", "t_new")
	if err != nil || record.TenantID != "t_new" {
		t.Fatalf("Transfer = %+v, %v", record, err)
	}
	if q.query != transferOwnershipSQL {
		t.Fatalf("query = %q", q.query)
	}
	if len(q.args) != 4 || q.args[0] != "order" || q.args[1] != "ord_1" || q.args[2] != "t_new" || q.args[3] != "t_old" {
		t.Fatalf("args = %#v", q.args)
	}

	q = &fakeAdminQueryer{scan: func(context.Context, ...any) error { return sql.ErrNoRows }}
	store = newAdminStore(nil, q, time.Second)
	if _, err := store.Transfer(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_wrong", "t_new"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("precondition Transfer error = %v", err)
	}
}

func TestAdminDeleteIsConditional(t *testing.T) {
	q := &fakeAdminQueryer{execResult: fakeResult(1)}
	store := newAdminStore(nil, q, time.Second)
	if err := store.Delete(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_acme"); err != nil {
		t.Fatal(err)
	}
	if q.query != deleteOwnershipSQL || len(q.args) != 3 || q.args[2] != "t_acme" {
		t.Fatalf("query/args = %q %#v", q.query, q.args)
	}

	q = &fakeAdminQueryer{execResult: fakeResult(0)}
	store = newAdminStore(nil, q, time.Second)
	if err := store.Delete(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_acme"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("precondition Delete error = %v", err)
	}
}

func TestAdminRejectsInvalidInputBeforeSQL(t *testing.T) {
	cases := []struct {
		name string
		call func(*AdminStore) error
	}{
		{"bad create type", func(s *AdminStore) error {
			_, err := s.Create(context.Background(), ResourceRef{Type: "Bad Type", ID: "ord_1"}, "t_acme")
			return err
		}},
		{"bad create id", func(s *AdminStore) error {
			_, err := s.Create(context.Background(), ResourceRef{Type: "order", ID: "bad id"}, "t_acme")
			return err
		}},
		{"bad create tenant", func(s *AdminStore) error {
			_, err := s.Create(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "bad")
			return err
		}},
		{"bad get", func(s *AdminStore) error {
			_, err := s.Get(context.Background(), ResourceRef{Type: "order", ID: ""})
			return err
		}},
		{"bad transfer from", func(s *AdminStore) error {
			_, err := s.Transfer(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "bad", "t_new")
			return err
		}},
		{"bad transfer to", func(s *AdminStore) error {
			_, err := s.Transfer(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_old", "bad")
			return err
		}},
		{"same transfer tenant", func(s *AdminStore) error {
			_, err := s.Transfer(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_old", "t_old")
			return err
		}},
		{"bad delete tenant", func(s *AdminStore) error {
			return s.Delete(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "bad")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := &fakeAdminQueryer{scan: recordScan("t_acme", testRecordTime()), execResult: fakeResult(1)}
			store := newAdminStore(nil, q, time.Second)
			if err := tc.call(store); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
			if q.queryCalls != 0 || q.execCalls != 0 {
				t.Fatal("invalid input reached SQL")
			}
		})
	}
}

func TestAdminDatabaseErrorsAreSanitized(t *testing.T) {
	const detail = "database secret detail"
	q := &fakeAdminQueryer{scan: func(context.Context, ...any) error { return errors.New(detail) }}
	store := newAdminStore(nil, q, time.Second)
	_, err := store.Get(context.Background(), ResourceRef{Type: "order", ID: "ord_1"})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
	if strings.Contains(err.Error(), detail) {
		t.Fatalf("error leaked database detail: %v", err)
	}

	q = &fakeAdminQueryer{execErr: errors.New(detail)}
	store = newAdminStore(nil, q, time.Second)
	err = store.Delete(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}, "t_acme")
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), detail) {
		t.Fatalf("delete error = %v", err)
	}
}

func TestAdminContextCancellationAndTimeout(t *testing.T) {
	q := &fakeAdminQueryer{scan: recordScan("t_acme", testRecordTime())}
	store := newAdminStore(nil, q, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Get(ctx, ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error = %v", err)
	}
	if q.queryCalls != 0 {
		t.Fatal("canceled operation reached SQL")
	}

	q = &fakeAdminQueryer{scan: func(ctx context.Context, dest ...any) error {
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("no deadline")
		}
		return context.DeadlineExceeded
	}}
	store = newAdminStore(nil, q, time.Nanosecond)
	if _, err := store.Get(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
}

func TestAdminCloseNilSafe(t *testing.T) {
	var store *AdminStore
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := newAdminStore(nil, &fakeAdminQueryer{}, time.Second).Close(); err != nil {
		t.Fatal(err)
	}
}
