package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
)

func TestReviewerCredentialBoundary(t *testing.T) {
	f := newReviewerFixture(t, 100)
	if rec := f.do(t, http.MethodGet, "/v1/approvals", f.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("reviewer token: %d %s", rec.Code, rec.Body.String())
	}
	for name, token := range map[string]string{
		"agent token":   tokenFor(agentSupport),
		"garbage token": "not-a-token",
		"empty token":   "",
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, http.MethodGet, "/v1/approvals", token, "")
			expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
		})
	}
}

func TestReviewerTokenCannotUseAgentEndpoints(t *testing.T) {
	f := newReviewerFixture(t, 100)
	rec := f.do(t, http.MethodPost, evaluatePath, f.token,
		`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"}}`)
	expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
}

func TestReviewerAuthenticationRunsBeforeDecisionBodyParsing(t *testing.T) {
	f := newReviewerFixture(t, 100)
	body := &tripwire{t: t}
	req := httptest.NewRequest(http.MethodPost, approvePath("apr_0000000000000001"), body)
	req.Header.Set("Authorization", bearer(agentSupport))
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
	if body.read != 0 {
		t.Fatalf("the request body was read %d times before authentication", body.read)
	}
}

func TestReviewerDecisionRejectsAnyCallerBody(t *testing.T) {
	f := newReviewerFixture(t, 100)
	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	for name, body := range map[string]string{
		"reviewer identity": `{"reviewer_id":"mallory"}`,
		"empty object":      `{}`,
		"malformed":         `{`,
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, http.MethodPost, approvePath(a.ID), f.token, body)
			expectError(t, rec, http.StatusBadRequest, CodeInvalidRequest, "")
			stored, err := f.approvals.Get(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.Status != "PENDING" {
				t.Fatalf("status = %s, want PENDING", stored.Status)
			}
		})
	}
}

func TestUnavailableApprovalManagerFailsClosed(t *testing.T) {
	f := newReviewerFixture(t, 100)
	h := NewHandler(Options{
		Health:    readyHealth(),
		Reviewers: f.reviewerDir,
		Approvals: &approval.Manager{},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/approvals", nil)
	req.Header.Set("Authorization", bearerReviewer(f))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	expectError(t, rec, http.StatusServiceUnavailable, CodeServiceUnavailable, "")
}

func bearerReviewer(f *reviewerFixture) string { return "Bearer " + f.token }

func TestReviewerQueryCannotSelectIdentity(t *testing.T) {
	f := newReviewerFixture(t, 100)
	rec := f.do(t, http.MethodGet, "/v1/approvals?reviewer_id=mallory", f.token, "")
	expectError(t, rec, http.StatusBadRequest, CodeInvalidRequest, "")

	a := f.createApproval(t, agentSupport, "payments.refund",
		map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}, 0)
	rec = f.do(t, http.MethodPost, approvePath(a.ID)+"?reviewer_id=mallory", f.token, "")
	expectError(t, rec, http.StatusBadRequest, CodeInvalidRequest, "")
	stored, err := f.approvals.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "PENDING" {
		t.Fatalf("status = %s, want PENDING", stored.Status)
	}
}
