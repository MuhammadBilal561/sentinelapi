package persistence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
)

type approvalRowScanner struct {
	withReview bool
	binding    sql.NullString
	review     sql.NullString
}

func (s approvalRowScanner) Scan(dest ...any) error {
	*(dest[0].(*string)) = "apr_0000000000000001"
	*(dest[1].(*string)) = "PENDING"
	*(dest[2].(*string)) = "support_bot"
	*(dest[3].(*string)) = "payments.refund"
	*(dest[4].(*int)) = 1
	*(dest[5].(*string)) = "write"
	*(dest[6].(*string)) = "mock.payments"
	*(dest[7].(*approval.ActionFingerprint)) = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	i := 8
	*(dest[i].(*sql.NullString)) = s.binding
	i++
	if s.withReview {
		*(dest[i].(*sql.NullString)) = s.review
		i++
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	*(dest[i].(*time.Time)) = at
	i++
	*(dest[i].(*time.Time)) = at.Add(time.Minute)
	i++
	*(dest[i].(*string)) = ""
	i++
	*(dest[i].(*sql.NullTime)) = sql.NullTime{}
	return nil
}

func TestScanApprovalBinding(t *testing.T) {
	const binding = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	a, err := scanApproval(approvalRowScanner{
		withReview: true,
		binding:    sql.NullString{String: binding, Valid: true},
		review:     sql.NullString{String: `{"n":9007199254740993}`, Valid: true},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.BindingFingerprint != approval.BindingFingerprint(binding) {
		t.Fatalf("binding = %q", a.BindingFingerprint)
	}
	if got := a.ReviewData["n"]; got != json.Number("9007199254740993") {
		t.Fatalf("review number = %#v", got)
	}

	a, err = scanApproval(approvalRowScanner{withReview: true}, true)
	if err != nil || a.BindingFingerprint != "" {
		t.Fatalf("NULL binding = %q, %v", a.BindingFingerprint, err)
	}

	a, err = scanApproval(approvalRowScanner{
		withReview: false,
		binding:    sql.NullString{String: binding, Valid: true},
	}, false)
	if err != nil || a.BindingFingerprint != approval.BindingFingerprint(binding) {
		t.Fatalf("summary binding = %q, %v", a.BindingFingerprint, err)
	}

	_, err = scanApproval(approvalRowScanner{
		withReview: false,
		binding:    sql.NullString{String: "not-a-fingerprint", Valid: true},
	}, false)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed binding error = %v", err)
	}
}

func TestStoreListPageValidatesBeforeDatabase(t *testing.T) {
	store := &Store{}
	page, err := store.ListPage(context.Background(), approval.ListOptions{})
	if err != nil || len(page.Approvals) != 0 {
		t.Fatalf("empty scope = %+v, %v", page, err)
	}
	if _, err := store.ListPage(context.Background(), approval.ListOptions{
		AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"}, Limit: approval.MaxListLimit + 1,
	}); !errors.Is(err, approval.ErrInvalidListOptions) {
		t.Fatalf("oversized limit error = %v", err)
	}
	if _, err := store.ListPage(context.Background(), approval.ListOptions{
		AgentScope: []string{"Bad Agent"}, ToolScope: []string{"payments.refund"},
	}); !errors.Is(err, approval.ErrInvalidScope) {
		t.Fatalf("invalid scope error = %v", err)
	}
	if _, err := store.ListPage(context.Background(), approval.ListOptions{
		AgentScope: []string{"support_bot"}, ToolScope: []string{"payments.refund"},
	}); !errors.Is(err, approval.ErrUnavailable) {
		t.Fatalf("nil database error = %v", err)
	}
}
