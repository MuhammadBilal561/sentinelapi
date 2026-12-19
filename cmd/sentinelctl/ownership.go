package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
)

const (
	ownershipWriterEnv = "SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL"
	ownershipTimeout   = 15 * time.Second
)

type ownershipAdmin interface {
	Create(ctx context.Context, resource ownership.ResourceRef, tenantID string) (ownership.OwnershipRecord, error)
	Get(ctx context.Context, resource ownership.ResourceRef) (ownership.OwnershipRecord, error)
	Transfer(ctx context.Context, resource ownership.ResourceRef, fromTenant, toTenant string) (ownership.OwnershipRecord, error)
	Delete(ctx context.Context, resource ownership.ResourceRef, expectedTenant string) error
	Close() error
}

type ownershipOpener func(ctx context.Context, dsn string) (ownershipAdmin, error)

type ownershipOutcome struct {
	code    int
	success string
}

func openOwnershipAdmin(ctx context.Context, dsn string) (ownershipAdmin, error) {
	return ownership.OpenPostgresAdmin(ctx, ownership.PostgresConfig{DatabaseURL: dsn})
}

func ownershipUsage(w io.Writer) {
	fmt.Fprint(w, `usage: sentinelctl ownership <command> [flags]

commands:
  add       insert a new ownership record (never overwrites)
  get       retrieve one ownership record
  transfer  conditionally transfer ownership
  delete    conditionally delete an ownership record

The writer database URL is read only from SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL.
`)
}

func ownershipCommand(args []string, lookup func(string) (string, bool), open ownershipOpener, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		ownershipUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "add":
		return ownershipAdd(args[1:], lookup, open, stdout, stderr)
	case "get":
		return ownershipGet(args[1:], lookup, open, stdout, stderr)
	case "transfer":
		return ownershipTransfer(args[1:], lookup, open, stdout, stderr)
	case "delete":
		return ownershipDelete(args[1:], lookup, open, stdout, stderr)
	case "help", "-h", "-help", "--help":
		ownershipUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "sentinelctl: unknown ownership command %q\n", truncate(args[0], 40))
		ownershipUsage(stderr)
		return exitUsage
	}
}

func ownershipAdd(args []string, lookup func(string) (string, bool), open ownershipOpener, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ownership add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resourceType := fs.String("resource-type", "", "resource type")
	resourceID := fs.String("resource-id", "", "resource ID")
	tenantID := fs.String("tenant-id", "", "owning tenant ID")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: ownership add takes no positional arguments")
		return exitUsage
	}
	ref, ok := validOwnershipRef(*resourceType, *resourceID, stderr)
	if !ok {
		return exitUsage
	}
	if !ownership.ValidTenantID(*tenantID) {
		fmt.Fprintln(stderr, "sentinelctl: invalid tenant ID")
		return exitUsage
	}
	dsn, ok := ownershipWriterDSN(lookup, stderr)
	if !ok {
		return exitFailure
	}
	return runOwnershipOperation(open, dsn, stdout, stderr, func(ctx context.Context, store ownershipAdmin) ownershipOutcome {
		record, err := store.Create(ctx, ref, *tenantID)
		if err != nil {
			return ownershipOutcome{code: reportOwnershipError(stderr, err)}
		}
		return ownershipOutcome{code: exitOK, success: formatOwnershipRecord(record)}
	})
}

func ownershipGet(args []string, lookup func(string) (string, bool), open ownershipOpener, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ownership get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resourceType := fs.String("resource-type", "", "resource type")
	resourceID := fs.String("resource-id", "", "resource ID")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: ownership get takes no positional arguments")
		return exitUsage
	}
	ref, ok := validOwnershipRef(*resourceType, *resourceID, stderr)
	if !ok {
		return exitUsage
	}
	dsn, ok := ownershipWriterDSN(lookup, stderr)
	if !ok {
		return exitFailure
	}
	return runOwnershipOperation(open, dsn, stdout, stderr, func(ctx context.Context, store ownershipAdmin) ownershipOutcome {
		record, err := store.Get(ctx, ref)
		if err != nil {
			return ownershipOutcome{code: reportOwnershipError(stderr, err)}
		}
		return ownershipOutcome{code: exitOK, success: formatOwnershipRecord(record)}
	})
}

func ownershipTransfer(args []string, lookup func(string) (string, bool), open ownershipOpener, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ownership transfer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resourceType := fs.String("resource-type", "", "resource type")
	resourceID := fs.String("resource-id", "", "resource ID")
	fromTenant := fs.String("from-tenant", "", "expected current tenant ID")
	toTenant := fs.String("to-tenant", "", "new tenant ID")
	confirm := fs.Bool("confirm", false, "confirm the transfer")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: ownership transfer takes no positional arguments")
		return exitUsage
	}
	ref, ok := validOwnershipRef(*resourceType, *resourceID, stderr)
	if !ok {
		return exitUsage
	}
	if !ownership.ValidTenantID(*fromTenant) {
		fmt.Fprintln(stderr, "sentinelctl: invalid from-tenant ID")
		return exitUsage
	}
	if !ownership.ValidTenantID(*toTenant) {
		fmt.Fprintln(stderr, "sentinelctl: invalid to-tenant ID")
		return exitUsage
	}
	if *fromTenant == *toTenant {
		fmt.Fprintln(stderr, "sentinelctl: from-tenant and to-tenant must differ")
		return exitUsage
	}
	if !*confirm {
		fmt.Fprintln(stderr, "sentinelctl: ownership transfer requires --confirm")
		return exitUsage
	}
	dsn, ok := ownershipWriterDSN(lookup, stderr)
	if !ok {
		return exitFailure
	}
	return runOwnershipOperation(open, dsn, stdout, stderr, func(ctx context.Context, store ownershipAdmin) ownershipOutcome {
		record, err := store.Transfer(ctx, ref, *fromTenant, *toTenant)
		if err != nil {
			return ownershipOutcome{code: reportOwnershipError(stderr, err)}
		}
		return ownershipOutcome{code: exitOK, success: formatOwnershipRecord(record)}
	})
}

func ownershipDelete(args []string, lookup func(string) (string, bool), open ownershipOpener, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ownership delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	resourceType := fs.String("resource-type", "", "resource type")
	resourceID := fs.String("resource-id", "", "resource ID")
	expectTenant := fs.String("expect-tenant", "", "expected current tenant ID")
	confirm := fs.Bool("confirm", false, "confirm the deletion")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: ownership delete takes no positional arguments")
		return exitUsage
	}
	ref, ok := validOwnershipRef(*resourceType, *resourceID, stderr)
	if !ok {
		return exitUsage
	}
	if !ownership.ValidTenantID(*expectTenant) {
		fmt.Fprintln(stderr, "sentinelctl: invalid expect-tenant ID")
		return exitUsage
	}
	if !*confirm {
		fmt.Fprintln(stderr, "sentinelctl: ownership delete requires --confirm")
		return exitUsage
	}
	dsn, ok := ownershipWriterDSN(lookup, stderr)
	if !ok {
		return exitFailure
	}
	return runOwnershipOperation(open, dsn, stdout, stderr, func(ctx context.Context, store ownershipAdmin) ownershipOutcome {
		if err := store.Delete(ctx, ref, *expectTenant); err != nil {
			return ownershipOutcome{code: reportOwnershipError(stderr, err)}
		}
		return ownershipOutcome{
			code:    exitOK,
			success: fmt.Sprintf("deleted ownership for resource_type=%s resource_id=%s expected_tenant=%s\n", ref.Type, ref.ID, *expectTenant),
		}
	})
}

func validOwnershipRef(resourceType, resourceID string, stderr io.Writer) (ownership.ResourceRef, bool) {
	if !ownership.ValidResourceType(resourceType) {
		fmt.Fprintln(stderr, "sentinelctl: invalid resource type")
		return ownership.ResourceRef{}, false
	}
	if !ownership.ValidResourceID(resourceID) {
		fmt.Fprintln(stderr, "sentinelctl: invalid resource ID")
		return ownership.ResourceRef{}, false
	}
	return ownership.ResourceRef{Type: resourceType, ID: resourceID}, true
}

func ownershipWriterDSN(lookup func(string) (string, bool), stderr io.Writer) (string, bool) {
	dsn, ok := lookup(ownershipWriterEnv)
	if !ok || strings.TrimSpace(dsn) == "" {
		fmt.Fprintf(stderr, "sentinelctl: %s is required and must be non-empty\n", ownershipWriterEnv)
		return "", false
	}
	return dsn, true
}

func runOwnershipOperation(open ownershipOpener, dsn string, stdout, stderr io.Writer, operation func(context.Context, ownershipAdmin) ownershipOutcome) (code int) {
	ctx, cancel := context.WithTimeout(context.Background(), ownershipTimeout)
	defer cancel()
	store, err := open(ctx, dsn)
	if err != nil || store == nil {
		fmt.Fprintln(stderr, "sentinelctl: cannot open the ownership writer database")
		return exitFailure
	}

	completed := false
	success := ""
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			if completed && code == exitOK {
				fmt.Fprintln(stderr, "sentinelctl: ownership operation completed but database connection cleanup failed; verify the record before retrying")
			} else {
				fmt.Fprintln(stderr, "sentinelctl: ownership operation did not complete cleanly and database connection cleanup failed; verify the record before retrying")
			}
			code = exitFailure
			return
		}
		if completed && code == exitOK && success != "" {
			fmt.Fprint(stdout, success)
		}
	}()

	outcome := operation(ctx, store)
	completed = true
	success = outcome.success
	return outcome.code
}

func reportOwnershipError(stderr io.Writer, err error) int {
	switch {
	case errors.Is(err, ownership.ErrAlreadyExists):
		fmt.Fprintln(stderr, "sentinelctl: ownership record already exists")
	case errors.Is(err, ownership.ErrNotFound):
		fmt.Fprintln(stderr, "sentinelctl: ownership record not found")
	case errors.Is(err, ownership.ErrPrecondition):
		fmt.Fprintln(stderr, "sentinelctl: ownership precondition failed; no record changed")
	case errors.Is(err, ownership.ErrInvalidInput):
		fmt.Fprintln(stderr, "sentinelctl: invalid ownership input")
	case errors.Is(err, ownership.ErrUnavailable):
		fmt.Fprintln(stderr, "sentinelctl: ownership database unavailable")
	default:
		fmt.Fprintln(stderr, "sentinelctl: ownership operation failed")
	}
	return exitFailure
}

func formatOwnershipRecord(record ownership.OwnershipRecord) string {
	return fmt.Sprintf("resource_type: %s\nresource_id: %s\ntenant_id: %s\nupdated_at: %s\n",
		record.ResourceType, record.ResourceID, record.TenantID, record.UpdatedAt.UTC().Format(time.RFC3339Nano))
}
