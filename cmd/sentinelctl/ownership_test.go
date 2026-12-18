package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
)

type fakeOwnershipAdmin struct {
	record     ownership.OwnershipRecord
	err        error
	closeErr   error
	closed     bool
	lastRef    ownership.ResourceRef
	lastFrom   string
	lastTo     string
	lastTenant string
	lastCtx    context.Context
}

func (f *fakeOwnershipAdmin) Create(ctx context.Context, resource ownership.ResourceRef, tenantID string) (ownership.OwnershipRecord, error) {
	f.lastCtx = ctx
	f.lastRef = resource
	f.lastTenant = tenantID
	return f.record, f.err
}

func (f *fakeOwnershipAdmin) Get(ctx context.Context, resource ownership.ResourceRef) (ownership.OwnershipRecord, error) {
	f.lastCtx = ctx
	f.lastRef = resource
	return f.record, f.err
}

func (f *fakeOwnershipAdmin) Transfer(ctx context.Context, resource ownership.ResourceRef, fromTenant, toTenant string) (ownership.OwnershipRecord, error) {
	f.lastCtx = ctx
	f.lastRef = resource
	f.lastFrom = fromTenant
	f.lastTo = toTenant
	return f.record, f.err
}

func (f *fakeOwnershipAdmin) Delete(ctx context.Context, resource ownership.ResourceRef, expectedTenant string) error {
	f.lastCtx = ctx
	f.lastRef = resource
	f.lastTenant = expectedTenant
	return f.err
}

func (f *fakeOwnershipAdmin) Close() error {
	f.closed = true
	return f.closeErr
}

type ownershipCLIResult struct {
	code   int
	stdout string
	stderr string
	opened string
}

func runOwnershipCLI(t *testing.T, args []string, env map[string]string, store ownershipAdmin, openErr error) ownershipCLIResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	opened := ""
	opener := func(_ context.Context, dsn string) (ownershipAdmin, error) {
		opened = dsn
		if openErr != nil {
			return nil, openErr
		}
		return store, nil
	}
	lookup := func(key string) (string, bool) {
		value, ok := env[key]
		return value, ok
	}
	code := ownershipCommand(args, lookup, opener, &stdout, &stderr)
	return ownershipCLIResult{code: code, stdout: stdout.String(), stderr: stderr.String(), opened: opened}
}

func writerEnv() map[string]string {
	return map[string]string{ownershipWriterEnv: "postgres://writer:secret@127.0.0.1:5432/db?sslmode=disable"}
}

func TestOwnershipHelpAndUsage(t *testing.T) {
	store := &fakeOwnershipAdmin{}
	if got := runOwnershipCLI(t, nil, writerEnv(), store, nil); got.code != exitUsage || !strings.Contains(got.stderr, "usage: sentinelctl ownership") {
		t.Fatalf("no subcommand: %+v", got)
	}
	if got := runOwnershipCLI(t, []string{"help"}, writerEnv(), store, nil); got.code != exitOK || !strings.Contains(got.stdout, "usage: sentinelctl ownership") {
		t.Fatalf("help: %+v", got)
	}
	for _, command := range []string{"add", "get", "transfer", "delete"} {
		t.Run(command, func(t *testing.T) {
			got := runOwnershipCLI(t, []string{command, "-h"}, writerEnv(), store, nil)
			if got.code != exitUsage || !strings.Contains(got.stderr, "Usage of ownership "+command) {
				t.Fatalf("-h: %+v", got)
			}
		})
	}
	if got := runOwnershipCLI(t, []string{"unknown"}, writerEnv(), store, nil); got.code != exitUsage || !strings.Contains(got.stderr, "unknown ownership command") {
		t.Fatalf("unknown: %+v", got)
	}
}

func TestOwnershipCLIRejectsBadFlagsAndMissingArguments(t *testing.T) {
	cases := map[string][]string{
		"add unknown flag":        {"add", "-bogus"},
		"add missing fields":      {"add"},
		"add extra argument":      {"add", "--resource-type", "order", "--resource-id", "ord_1", "--tenant-id", "t_acme", "extra"},
		"get missing fields":      {"get"},
		"get unknown flag":        {"get", "--tenant-id", "t_acme"},
		"transfer missing owner":  {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--to-tenant", "t_new", "--confirm"},
		"transfer missing target": {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "t_old", "--confirm"},
		"transfer no confirm":     {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "t_old", "--to-tenant", "t_new"},
		"delete missing expect":   {"delete", "--resource-type", "order", "--resource-id", "ord_1", "--confirm"},
		"delete no confirm":       {"delete", "--resource-type", "order", "--resource-id", "ord_1", "--expect-tenant", "t_acme"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			store := &fakeOwnershipAdmin{}
			got := runOwnershipCLI(t, args, writerEnv(), store, nil)
			if got.code != exitUsage {
				t.Fatalf("code = %d, want %d; stderr %q", got.code, exitUsage, got.stderr)
			}
			if store.lastCtx != nil || store.closed {
				t.Fatal("usage failure opened or used the database")
			}
		})
	}
}

func TestOwnershipCLIRejectsInvalidIdentifiers(t *testing.T) {
	cases := map[string][]string{
		"add type":      {"add", "--resource-type", "Bad Type", "--resource-id", "ord_1", "--tenant-id", "t_acme"},
		"add id":        {"add", "--resource-type", "order", "--resource-id", "bad id", "--tenant-id", "t_acme"},
		"add tenant":    {"add", "--resource-type", "order", "--resource-id", "ord_1", "--tenant-id", "bad"},
		"get id":        {"get", "--resource-type", "order", "--resource-id", "bad id"},
		"transfer from": {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "bad", "--to-tenant", "t_new", "--confirm"},
		"transfer to":   {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "t_old", "--to-tenant", "bad", "--confirm"},
		"transfer same": {"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "t_old", "--to-tenant", "t_old", "--confirm"},
		"delete expect": {"delete", "--resource-type", "order", "--resource-id", "ord_1", "--expect-tenant", "bad", "--confirm"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			store := &fakeOwnershipAdmin{}
			got := runOwnershipCLI(t, args, writerEnv(), store, nil)
			if got.code != exitUsage {
				t.Fatalf("code = %d, want %d; stderr %q", got.code, exitUsage, got.stderr)
			}
			if store.lastCtx != nil {
				t.Fatal("invalid input opened the database")
			}
		})
	}
}

func TestOwnershipCLIWriterDSNIsRequiredAndNeverFallsBack(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"missing":      {},
		"empty":        {ownershipWriterEnv: "   "},
		"runtime only": {"RESOURCE_OWNERSHIP_DATABASE_URL": "postgres://runtime:secret@127.0.0.1/db?sslmode=disable"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeOwnershipAdmin{}
			got := runOwnershipCLI(t, []string{"get", "--resource-type", "order", "--resource-id", "ord_1"}, env, store, nil)
			if got.code != exitFailure || !strings.Contains(got.stderr, ownershipWriterEnv) {
				t.Fatalf("result = %+v", got)
			}
			if got.opened != "" || store.lastCtx != nil {
				t.Fatal("the CLI opened a database without the writer DSN")
			}
		})
	}
}

func TestOwnershipCLISuccessfulCommands(t *testing.T) {
	zone := time.FixedZone("offset", 3600)
	record := ownership.OwnershipRecord{
		ResourceType: "order", ResourceID: "ord_1", TenantID: "t_acme",
		UpdatedAt: time.Date(2026, 1, 2, 4, 4, 5, 0, zone),
	}
	cases := []struct {
		name  string
		args  []string
		check func(*testing.T, *fakeOwnershipAdmin)
	}{
		{"add", []string{"add", "--resource-type", "order", "--resource-id", "ord_1", "--tenant-id", "t_acme"}, func(t *testing.T, s *fakeOwnershipAdmin) {
			if s.lastTenant != "t_acme" || s.lastRef != (ownership.ResourceRef{Type: "order", ID: "ord_1"}) {
				t.Fatalf("create call = %+v %s", s.lastRef, s.lastTenant)
			}
		}},
		{"get", []string{"get", "--resource-type", "order", "--resource-id", "ord_1"}, func(t *testing.T, s *fakeOwnershipAdmin) {
			if s.lastRef != (ownership.ResourceRef{Type: "order", ID: "ord_1"}) {
				t.Fatalf("get call = %+v", s.lastRef)
			}
		}},
		{"transfer", []string{"transfer", "--resource-type", "order", "--resource-id", "ord_1", "--from-tenant", "t_old", "--to-tenant", "t_new", "--confirm"}, func(t *testing.T, s *fakeOwnershipAdmin) {
			if s.lastFrom != "t_old" || s.lastTo != "t_new" {
				t.Fatalf("transfer call = %s -> %s", s.lastFrom, s.lastTo)
			}
		}},
		{"delete", []string{"delete", "--resource-type", "order", "--resource-id", "ord_1", "--expect-tenant", "t_acme", "--confirm"}, func(t *testing.T, s *fakeOwnershipAdmin) {
			if s.lastTenant != "t_acme" {
				t.Fatalf("delete call = %s", s.lastTenant)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeOwnershipAdmin{record: record}
			got := runOwnershipCLI(t, tc.args, writerEnv(), store, nil)
			if got.code != exitOK {
				t.Fatalf("code = %d; stderr %q", got.code, got.stderr)
			}
			if got.opened != writerEnv()[ownershipWriterEnv] {
				t.Fatal("the CLI did not use the writer DSN")
			}
			if !store.closed {
				t.Fatal("the database handle was not closed")
			}
			if store.lastCtx == nil {
				t.Fatal("the operation context was not passed")
			}
			if _, ok := store.lastCtx.Deadline(); !ok {
				t.Fatal("the operation context has no deadline")
			}
			if strings.Contains(got.stdout+got.stderr, "postgres://") || strings.Contains(got.stdout+got.stderr, "secret") {
				t.Fatalf("output exposed credentials: %q %q", got.stdout, got.stderr)
			}
			if strings.Contains(got.stdout, "updated_at:") && !strings.Contains(got.stdout, "2026-01-02T03:04:05Z") {
				t.Fatalf("timestamp was not rendered in UTC: %q", got.stdout)
			}
		})
	}
}

func TestOwnershipCLIErrorsAreNonzeroAndSanitized(t *testing.T) {
	cases := []struct {
		name    string
		store   ownershipAdmin
		openErr error
	}{
		{name: "duplicate", store: &fakeOwnershipAdmin{err: ownership.ErrAlreadyExists}},
		{name: "missing", store: &fakeOwnershipAdmin{err: ownership.ErrNotFound}},
		{name: "precondition", store: &fakeOwnershipAdmin{err: ownership.ErrPrecondition}},
		{name: "unavailable", store: &fakeOwnershipAdmin{err: ownership.ErrUnavailable}},
		{name: "unknown store error", store: &fakeOwnershipAdmin{err: errors.New("postgres://writer:secret@host/db")}},
		{name: "open error", openErr: errors.New("postgres://writer:secret@host/db")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runOwnershipCLI(t, []string{"get", "--resource-type", "order", "--resource-id", "ord_1"}, writerEnv(), tc.store, tc.openErr)
			if got.code != exitFailure {
				t.Fatalf("code = %d, want %d", got.code, exitFailure)
			}
			if strings.Contains(got.stdout+got.stderr, "postgres://") || strings.Contains(got.stdout+got.stderr, "secret") {
				t.Fatalf("output exposed credentials: %q %q", got.stdout, got.stderr)
			}
			if fake, ok := tc.store.(*fakeOwnershipAdmin); ok && !fake.closed {
				t.Fatal("the database handle was not closed after an operation error")
			}
		})
	}
}

func TestOwnershipCLICloseErrors(t *testing.T) {
	record := ownership.OwnershipRecord{
		ResourceType: "order", ResourceID: "ord_1", TenantID: "t_acme",
		UpdatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	t.Run("successful operation then close failure", func(t *testing.T) {
		store := &fakeOwnershipAdmin{record: record, closeErr: errors.New("close-secret")}
		got := runOwnershipCLI(t, []string{"get", "--resource-type", "order", "--resource-id", "ord_1"}, writerEnv(), store, nil)
		if got.code != exitFailure {
			t.Fatalf("code = %d, want %d", got.code, exitFailure)
		}
		if got.stdout != "" {
			t.Fatalf("success output was printed before cleanup completed: %q", got.stdout)
		}
		if !strings.Contains(got.stderr, "completed but database connection cleanup failed") {
			t.Fatalf("stderr = %q", got.stderr)
		}
		if strings.Contains(got.stderr, "close-secret") {
			t.Fatalf("stderr exposed the close error: %q", got.stderr)
		}
	})

	t.Run("operation failure and close failure", func(t *testing.T) {
		store := &fakeOwnershipAdmin{err: ownership.ErrPrecondition, closeErr: errors.New("close-secret")}
		got := runOwnershipCLI(t, []string{"get", "--resource-type", "order", "--resource-id", "ord_1"}, writerEnv(), store, nil)
		if got.code != exitFailure {
			t.Fatalf("code = %d, want %d", got.code, exitFailure)
		}
		if !strings.Contains(got.stderr, "ownership precondition failed") ||
			!strings.Contains(got.stderr, "did not complete cleanly") {
			t.Fatalf("stderr = %q", got.stderr)
		}
		if strings.Contains(got.stderr, "close-secret") {
			t.Fatalf("stderr exposed the close error: %q", got.stderr)
		}
	})
}
