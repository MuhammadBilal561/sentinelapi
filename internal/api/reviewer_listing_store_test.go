package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

type listingStore struct {
	approval.Store
	pageCalls    int
	summaryCalls int
	options      approval.ListOptions
	page         approval.ListPage
	err          error
}

func (s *listingStore) Available() bool { return true }

func (s *listingStore) ListPage(_ context.Context, options approval.ListOptions) (approval.ListPage, error) {
	s.pageCalls++
	s.options = options
	return s.page, s.err
}

func (s *listingStore) ListSummaries(context.Context) ([]approval.Approval, error) {
	s.summaryCalls++
	return nil, errors.New("legacy listing must not be called")
}

func TestApprovalListUsesBoundedStorePage(t *testing.T) {
	f := newReviewerFixture(t, 100)
	ledger, err := audit.New(audit.Config{Capacity: 10})
	if err != nil {
		t.Fatal(err)
	}
	store := &listingStore{page: approval.ListPage{
		Approvals: []approval.Summary{{
			ID: "apr_0000000000000001", Status: approval.Pending,
			AgentID: agentSupport, ToolName: "payments.refund", ToolVersion: 1,
			ToolRisk:  registry.RiskWrite,
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			ExpiresAt: time.Date(2026, 1, 2, 3, 19, 5, 0, time.UTC),
		}},
		NextCursor: "apr_0000000000000001",
	}}
	mgr, err := approval.New(approval.Config{Capacity: 10, Audit: ledger, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{Health: readyHealth(), Reviewers: f.reviewerDir, Approvals: mgr})
	req := httptest.NewRequest(http.MethodGet,
		"/v1/approvals?status=PENDING&agent_id="+agentSupport+"&tool_name=payments.refund&limit=1&cursor=apr_0000000000000000", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if store.pageCalls != 1 || store.summaryCalls != 0 {
		t.Fatalf("page calls = %d, legacy calls = %d", store.pageCalls, store.summaryCalls)
	}
	if !slices.Contains(store.options.AgentScope, agentReader) || !slices.Contains(store.options.AgentScope, agentSupport) ||
		!slices.Contains(store.options.ToolScope, "orders.lookup") || !slices.Contains(store.options.ToolScope, "payments.refund") {
		t.Fatalf("trusted scope = %+v", store.options)
	}
	if store.options.Status != approval.Pending || store.options.AgentID != agentSupport ||
		store.options.ToolName != "payments.refund" || store.options.Limit != 1 ||
		store.options.Cursor != "apr_0000000000000000" {
		t.Fatalf("options = %+v", store.options)
	}
	var body approvalListBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Approvals) != 1 || body.NextCursor != "apr_0000000000000001" {
		t.Fatalf("body = %+v", body)
	}
	for _, forbidden := range []string{`"review"`, `"arguments"`, `"executor"`, `"fingerprint"`} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("list response contains %s: %s", forbidden, rec.Body.String())
		}
	}
}

func TestApprovalListMapsStoreFailureToServiceUnavailable(t *testing.T) {
	f := newReviewerFixture(t, 100)
	ledger, _ := audit.New(audit.Config{Capacity: 10})
	store := &listingStore{err: approval.ErrUnavailable}
	mgr, err := approval.New(approval.Config{Capacity: 10, Audit: ledger, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{Health: readyHealth(), Reviewers: f.reviewerDir, Approvals: mgr})
	req := httptest.NewRequest(http.MethodGet, "/v1/approvals", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	expectError(t, rec, http.StatusServiceUnavailable, CodeServiceUnavailable, "")
}
