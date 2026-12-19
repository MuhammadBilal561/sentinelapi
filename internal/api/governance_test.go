package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
)

type fakeGovernor struct {
	evaluation governance.Evaluation
	execution  governance.ExecuteResult
	err        error
	lastEval   governance.EvaluateRequest
	lastExec   governance.ExecuteRequest
}

func (f *fakeGovernor) Evaluate(req governance.EvaluateRequest) (governance.Evaluation, error) {
	return f.EvaluateContext(context.Background(), req)
}

func (f *fakeGovernor) EvaluateContext(ctx context.Context, req governance.EvaluateRequest) (governance.Evaluation, error) {
	f.lastEval = req
	return f.evaluation, f.err
}

func (f *fakeGovernor) Execute(ctx context.Context, req governance.ExecuteRequest) (governance.ExecuteResult, error) {
	f.lastExec = req
	return f.execution, f.err
}

func governanceError(code governance.ErrorCode) error {
	return &governance.Error{Code: code}
}

func TestEvaluateReturnsTheGovernorDecision(t *testing.T) {
	gov := &fakeGovernor{evaluation: governance.Evaluation{Decision: governance.OutcomeAllow, Reason: "ALLOWED"}}
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
	rec := postRequest(h, evaluatePath, asAgent(agentReader),
		`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		RequestID  string `json:"request_id"`
		Decision   string `json:"decision"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.RequestID == "" || body.Decision != "ALLOW" || body.ReasonCode != "ALLOWED" {
		t.Fatalf("body = %+v", body)
	}
	if gov.lastEval.ToolName != "orders.lookup" || gov.lastEval.Principal.AgentID() != agentReader {
		t.Fatalf("governor received %+v", gov.lastEval)
	}
}

func TestExecuteAllowedReturnsTheExecution(t *testing.T) {
	gov := &fakeGovernor{execution: governance.ExecuteResult{
		Decision: governance.OutcomeAllow,
		Reason:   "ALLOWED",
		Executed: true,
		Output:   map[string]any{"operation": "orders.lookup"},
	}}
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
	rec := postRequest(h, executePath, asAgent(agentReader),
		`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"},"idempotency_key":"idem_key_1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Decision  string `json:"decision"`
		Execution *struct {
			Status string         `json:"status"`
			Output map[string]any `json:"output"`
		} `json:"execution"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Decision != "ALLOW" || body.Execution == nil || body.Execution.Status != "SUCCEEDED" || body.Execution.Output["operation"] != "orders.lookup" {
		t.Fatalf("body = %+v", body)
	}
	if gov.lastExec.IdempotencyKey != "idem_key_1" || gov.lastExec.ToolName != "orders.lookup" {
		t.Fatalf("governor received %+v", gov.lastExec)
	}
}

func TestExecuteApprovalRequiredReturns202(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	gov := &fakeGovernor{execution: governance.ExecuteResult{
		Decision: governance.OutcomeRequireApproval,
		Reason:   "APPROVAL_REQUIRED",
		Approval: &governance.ApprovalInfo{ID: "apr_0000000000000001", Status: "PENDING", ExpiresAt: expires},
	}}
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
	rec := postRequest(h, executePath, asAgent(agentSupport),
		`{"tool_name":"payments.refund","arguments":{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":500,"reason":"x"},"idempotency_key":"idem_key_1"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Decision string `json:"decision"`
		Approval *struct {
			ID        string `json:"id"`
			Status    string `json:"status"`
			ExpiresAt string `json:"expires_at"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Decision != "REQUIRE_APPROVAL" || body.Approval == nil ||
		body.Approval.ID != "apr_0000000000000001" || body.Approval.Status != "PENDING" ||
		body.Approval.ExpiresAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("body = %+v", body)
	}
}

func TestExecuteApprovedReturnsConsumedApprovalAndExecution(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	gov := &fakeGovernor{execution: governance.ExecuteResult{
		Decision: governance.OutcomeRequireApproval,
		Reason:   "APPROVAL_REQUIRED",
		Executed: true,
		Approval: &governance.ApprovalInfo{ID: "apr_0000000000000001", Status: "CONSUMED", ExpiresAt: expires},
		Output:   map[string]any{"refund_status": "refund_simulated"},
	}}
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
	rec := postRequest(h, executePath, asAgent(agentSupport),
		`{"tool_name":"payments.refund","arguments":{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":500,"reason":"x"},"idempotency_key":"idem_key_1","approval_id":"apr_0000000000000001"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Decision string `json:"decision"`
		Approval *struct {
			Status string `json:"status"`
		} `json:"approval"`
		Execution *struct {
			Status string `json:"status"`
		} `json:"execution"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Decision != "REQUIRE_APPROVAL" || body.Approval == nil || body.Approval.Status != "CONSUMED" ||
		body.Execution == nil || body.Execution.Status != "SUCCEEDED" {
		t.Fatalf("body = %+v", body)
	}
}
func TestGovernanceErrorCodesAreMapped(t *testing.T) {
	cases := []struct {
		code   governance.ErrorCode
		status int
		want   string
	}{
		{governance.CodePolicyDenied, http.StatusForbidden, CodePolicyDenied},
		{governance.CodeApprovalNotFound, http.StatusNotFound, CodeApprovalNotFound},
		{governance.CodeApprovalNotReady, http.StatusConflict, CodeApprovalNotReady},
		{governance.CodeApprovalRejected, http.StatusForbidden, CodeApprovalRejected},
		{governance.CodeApprovalExpired, http.StatusConflict, CodeApprovalExpired},
		{governance.CodeApprovalConsumed, http.StatusConflict, CodeApprovalConsumed},
		{governance.CodeApprovalMismatch, http.StatusForbidden, CodeApprovalMismatch},
		{governance.CodeApprovalNotRequired, http.StatusConflict, CodeApprovalNotRequired},
		{governance.CodeApprovalCapacity, http.StatusServiceUnavailable, CodeApprovalCapacity},
		{governance.CodeReviewDataTooLarge, http.StatusRequestEntityTooLarge, CodeReviewDataTooLarge},
		{governance.CodeAuditUnavailable, http.StatusServiceUnavailable, CodeAuditUnavailable},
		{governance.CodeExecutorUnavailable, http.StatusServiceUnavailable, CodeExecutorUnavailable},
		{governance.CodeOwnershipDenied, http.StatusForbidden, CodeOwnershipDenied},
		{governance.CodeOwnershipUnavailable, http.StatusServiceUnavailable, CodeOwnershipUnavailable},
		{governance.CodeExecutionFailed, http.StatusInternalServerError, CodeExecutionFailed},
		{governance.CodeExecutionOutcomeUnknown, http.StatusInternalServerError, CodeOutcomeUnknown},
		{governance.CodeUnavailable, http.StatusServiceUnavailable, CodeServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(string(tc.code), func(t *testing.T) {
			gov := &fakeGovernor{err: governanceError(tc.code)}
			h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
			rec := postRequest(h, evaluatePath, asAgent(agentReader),
				`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"}}`)
			expectError(t, rec, tc.status, tc.want, "")
		})
	}
}

func TestUnexpectedGovernanceErrorIsInternal(t *testing.T) {
	gov := &fakeGovernor{err: context.DeadlineExceeded}
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry(), Governor: gov}))
	rec := postRequest(h, evaluatePath, asAgent(agentReader),
		`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"}}`)
	expectError(t, rec, http.StatusInternalServerError, CodeInternalError, "")
}

func TestNilGovernorFailsClosed(t *testing.T) {
	h := NewHandler(withAuth(Options{Health: readyHealth(), Registry: testRegistry()}))
	rec := postRequest(h, evaluatePath, asAgent(agentReader),
		`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1"}}`)
	expectError(t, rec, http.StatusServiceUnavailable, CodeServiceUnavailable, "")
}
