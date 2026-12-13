package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
)

func TestReviewerCanApprovePendingApproval(t *testing.T) {
	f := newReviewerFixture(t, 100)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	rec := f.doHeaders(t, http.MethodPost, approvePath(a.ID), f.token, "", map[string]string{"X-Reviewer-ID": "mallory"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	detail := decodeApprovalDetail(t, rec)
	if detail.Status != string(approval.Approved) || detail.ReviewerID != testReviewerID {
		t.Fatalf("detail = %+v", detail)
	}
	events := eventTypeStrings(f.ledger)
	if !slices.Equal(events, []string{"approval.requested", "approval.approved"}) {
		t.Fatalf("events = %v", events)
	}
	records := f.ledger.Snapshot()
	if records[1].Event.ReviewerID != testReviewerID {
		t.Fatalf("audit reviewer = %q", records[1].Event.ReviewerID)
	}

	expectError(t, f.do(t, http.MethodPost, approvePath(a.ID), f.token, ""), http.StatusConflict, CodeApprovalNotReady, "")
	expectError(t, f.do(t, http.MethodPost, rejectPath(a.ID), f.token, ""), http.StatusConflict, CodeApprovalNotReady, "")
}

func TestReviewerCanRejectPendingApproval(t *testing.T) {
	f := newReviewerFixture(t, 100)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	rec := f.do(t, http.MethodPost, rejectPath(a.ID), f.token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body.String())
	}
	if detail := decodeApprovalDetail(t, rec); detail.Status != string(approval.Rejected) || detail.ReviewerID != testReviewerID {
		t.Fatalf("detail = %+v", detail)
	}
	if events := eventTypeStrings(f.ledger); !slices.Equal(events, []string{"approval.requested", "approval.rejected"}) {
		t.Fatalf("events = %v", events)
	}
	expectError(t, f.do(t, http.MethodPost, approvePath(a.ID), f.token, ""), http.StatusForbidden, CodeApprovalRejected, "")
}

func TestExpiredApprovalCannotBeDecided(t *testing.T) {
	f := newReviewerFixture(t, 100)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, time.Minute)
	f.clock.Advance(time.Minute)
	expectError(t, f.do(t, http.MethodPost, approvePath(a.ID), f.token, ""), http.StatusConflict, CodeApprovalExpired, "")
	stored, err := f.approvals.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Expired {
		t.Fatalf("status = %s, want EXPIRED", stored.Status)
	}
	if events := eventTypeStrings(f.ledger); !slices.Equal(events, []string{"approval.requested", "approval.expired"}) {
		t.Fatalf("events = %v", events)
	}
}

func TestConsumedApprovalCannotBeReconsidered(t *testing.T) {
	f := newReviewerFixture(t, 100)
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	a := f.createApproval(t, agentSupport, "payments.refund", args, 0)
	if rec := f.do(t, http.MethodPost, approvePath(a.ID), f.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	principal, err := testAuth().authenticator.Authenticate(tokenFor(agentSupport))
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := testRegistry().Tool("payments.refund")
	if _, err := f.approvals.Consume(a.ID, approval.Action{Principal: principal, Tool: tool, Arguments: args}); err != nil {
		t.Fatal(err)
	}
	expectError(t, f.do(t, http.MethodPost, rejectPath(a.ID), f.token, ""), http.StatusConflict, CodeApprovalConsumed, "")
}

func TestConcurrentApproveAndRejectAllowOneDecision(t *testing.T) {
	f := newReviewerFixture(t, 1000)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)

	const attempts = 16
	statuses := make(chan int, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		path := approvePath(a.ID)
		if i%2 == 1 {
			path = rejectPath(a.ID)
		}
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			rec := f.do(t, http.MethodPost, path, f.token, "")
			statuses <- rec.Code
		}(path)
	}
	wg.Wait()
	close(statuses)

	successes := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			successes++
		case http.StatusConflict, http.StatusForbidden:
		default:
			t.Fatalf("unexpected status %d", status)
		}
	}
	if successes != 1 {
		t.Fatalf("successful decisions = %d, want 1", successes)
	}
	events := eventTypeStrings(f.ledger)
	if len(events) != 2 || events[0] != "approval.requested" ||
		(events[1] != "approval.approved" && events[1] != "approval.rejected") {
		t.Fatalf("events = %v", events)
	}
}

func TestApprovalDecisionAuditFailureLeavesStateUnchanged(t *testing.T) {
	f := newReviewerFixture(t, 1)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	expectError(t, f.do(t, http.MethodPost, approvePath(a.ID), f.token, ""), http.StatusServiceUnavailable, CodeAuditUnavailable, "")
	stored, err := f.approvals.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Pending {
		t.Fatalf("status = %s, want PENDING", stored.Status)
	}
	if events := eventTypeStrings(f.ledger); !slices.Equal(events, []string{"approval.requested"}) {
		t.Fatalf("events = %v", events)
	}
}

func TestApprovalRejectionAuditFailureLeavesStateUnchanged(t *testing.T) {
	f := newReviewerFixture(t, 1)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	expectError(t, f.do(t, http.MethodPost, rejectPath(a.ID), f.token, ""), http.StatusServiceUnavailable, CodeAuditUnavailable, "")
	stored, err := f.approvals.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Pending {
		t.Fatalf("status = %s, want PENDING", stored.Status)
	}
	if events := eventTypeStrings(f.ledger); !slices.Equal(events, []string{"approval.requested"}) {
		t.Fatalf("events = %v", events)
	}
}

func TestApprovalReadsDoNotAppendAuditEvents(t *testing.T) {
	f := newReviewerFixture(t, 100)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	if rec := f.do(t, http.MethodGet, "/v1/approvals", f.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("list: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, approvalPath(a.ID), f.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("detail: %d", rec.Code)
	}
	if events := eventTypeStrings(f.ledger); !slices.Equal(events, []string{"approval.requested"}) {
		t.Fatalf("reads appended audit events: %v", events)
	}
}
