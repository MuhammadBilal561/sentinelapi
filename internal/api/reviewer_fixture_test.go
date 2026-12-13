package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

const testReviewerID = "reviewer_one"

type reviewerClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *reviewerClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *reviewerClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type reviewerFixture struct {
	handler     http.Handler
	approvals   *approval.Manager
	ledger      *audit.Ledger
	clock       *reviewerClock
	token       string
	reviewerDir *reviewers.Directory
}

func newReviewerFixture(t *testing.T, ledgerCapacity int) *reviewerFixture {
	t.Helper()
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(i*23 + 9)
	}
	key, err := reviewers.GenerateKey(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(map[string]any{
		"reviewers_version": 1,
		"reviewers": []map[string]any{{
			"reviewer_id":    testReviewerID,
			"keys":           []map[string]any{{"key_id": key.ID, "hash": authn.FormatHash(key.Hash)}},
			"allowed_agents": []string{agentReader, agentSupport},
			"allowed_tools":  []string{"orders.lookup", "payments.refund"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	agentIDs := map[string]bool{}
	for agent := range testAuth().tokens {
		agentIDs[agent] = true
	}
	dir, err := reviewers.Parse(doc, func(agent string) bool { return agentIDs[agent] }, testRegistry().Has)
	if err != nil {
		t.Fatal(err)
	}
	clock := &reviewerClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ledger, err := audit.New(audit.Config{Capacity: ledgerCapacity})
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.New(approval.Config{Capacity: 100, Audit: ledger, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Options{
		Health:        readyHealth(),
		Registry:      testRegistry(),
		Authenticator: testAuth().authenticator,
		Authorizer:    testAuth().authorizer,
		Reviewers:     dir,
		Approvals:     approvals,
	})
	return &reviewerFixture{
		handler:     handler,
		approvals:   approvals,
		ledger:      ledger,
		clock:       clock,
		token:       key.Token,
		reviewerDir: dir,
	}
}

func (f *reviewerFixture) do(t *testing.T, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return f.doHeaders(t, method, path, token, body, nil)
}

func (f *reviewerFixture) doHeaders(t *testing.T, method, path, token, body string, extra map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range extra {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *reviewerFixture) createApproval(t *testing.T, agent, toolName string, args map[string]any, ttl time.Duration) approval.Approval {
	t.Helper()
	info, ok := testRegistry().Tool(toolName)
	if !ok {
		t.Fatalf("tool %s is not registered", toolName)
	}
	principal, err := testAuth().authenticator.Authenticate(tokenFor(agent))
	if err != nil {
		t.Fatal(err)
	}
	created, err := f.approvals.Create(approval.Request{
		Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired},
		Action:   approval.Action{Principal: principal, Tool: info, Arguments: args},
		TTL:      ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func approvalPath(id string) string  { return "/v1/approvals/" + id }
func approvePath(id string) string   { return approvalPath(id) + "/approve" }
func rejectPath(id string) string    { return approvalPath(id) + "/reject" }
func approvalFilter(q string) string { return "/v1/approvals?" + q }
func mustApprovalID(t *testing.T, a approval.Approval) string {
	t.Helper()
	if !audit.ValidApprovalID(a.ID) {
		t.Fatalf("invalid approval ID %q", a.ID)
	}
	return a.ID
}

func decodeErrorDetail(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return body.Error.Code, body.Error.Message
}

func decodeApprovalDetail(t *testing.T, rec *httptest.ResponseRecorder) approvalDetail {
	t.Helper()
	var body approvalDetailBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode detail %q: %v", rec.Body.String(), err)
	}
	return body.Approval
}

func decodeApprovalList(t *testing.T, rec *httptest.ResponseRecorder) approvalListBody {
	t.Helper()
	var body approvalListBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode list %q: %v", rec.Body.String(), err)
	}
	return body
}

func eventTypeStrings(ledger *audit.Ledger) []string {
	records := ledger.Snapshot()
	out := make([]string, len(records))
	for i, rec := range records {
		out[i] = string(rec.Event.Type)
	}
	return out
}
