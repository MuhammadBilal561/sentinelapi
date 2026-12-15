package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/agents"
	"github.com/MuhammadBilal561/sentinelapi/internal/api"
	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

type countingExecutor struct {
	mu    sync.Mutex
	calls int
	tools []string
}

func (c *countingExecutor) Execute(ctx context.Context, in executor.Input) (executor.Result, error) {
	if err := ctx.Err(); err != nil {
		return executor.Result{}, err
	}
	c.mu.Lock()
	c.calls++
	c.tools = append(c.tools, in.ToolName)
	c.mu.Unlock()
	return executor.Result{Output: map[string]any{
		"operation":     in.ToolName,
		"refund_status": "refund_simulated",
	}}, nil
}

func (c *countingExecutor) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type governedHTTPFixture struct {
	addr      string
	client    *http.Client
	approvals *approval.Manager
	spy       *countingExecutor
}

func newGovernedHTTPFixture(t *testing.T) *governedHTTPFixture {
	t.Helper()
	resourceOwnership, err := ownership.Load(validOwnershipPath(t))
	if err != nil {
		t.Fatal(err)
	}
	return newGovernedHTTPFixtureWithOwnership(t, resourceOwnership)
}

func newGovernedHTTPFixtureWithOwnership(t *testing.T, resourceOwnership ownership.Provider) *governedHTTPFixture {
	t.Helper()
	reg, err := registry.Load(exampleRegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	agentDir, err := agents.Load(validAgentsPath(t), reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(validPolicyPath(t), reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	reviewerDir, err := reviewers.Load(validReviewersPath(t), agentDir.HasAgent, reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := audit.New(audit.Config{Capacity: 1000})
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.New(approval.Config{Capacity: 100, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	spy := &countingExecutor{}
	executors, err := executor.NewRegistry(
		executor.Registration{ID: executor.MockOrdersID, Executor: spy},
		executor.Registration{ID: executor.MockPaymentsID, Executor: spy},
		executor.Registration{ID: executor.MockAccountsID, Executor: spy},
	)
	if err != nil {
		t.Fatal(err)
	}
	governor, err := governance.New(governance.Config{
		Registry:  reg,
		Policy:    pol,
		Approvals: approvals,
		Executors: executors,
		Ownership: resourceOwnership,
		Audit:     ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := api.NewHandler(api.Options{
		Registry:      reg,
		Authenticator: agentDir.Authenticator(),
		Authorizer:    agentDir.Authorizer(),
		Governor:      governor,
		Reviewers:     reviewerDir,
		Approvals:     approvals,
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &governedHTTPFixture{
		addr:      strings.TrimPrefix(srv.URL, "http://"),
		client:    newTestClient(t),
		approvals: approvals,
		spy:       spy,
	}
}

func refundCall(approvalID string) string {
	call := `{"tool_name":"payments.refund","arguments":{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":500,"reason":"x"},"idempotency_key":"idem_key_1"`
	if approvalID != "" {
		call += fmt.Sprintf(`,"approval_id":%q`, approvalID)
	}
	return call + "}"
}

func pendingApprovalID(t *testing.T, body string) string {
	t.Helper()
	var pending struct {
		Approval *struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"approval"`
	}
	if err := json.Unmarshal([]byte(body), &pending); err != nil {
		t.Fatalf("decode pending approval %q: %v", body, err)
	}
	if pending.Approval == nil || !strings.HasPrefix(pending.Approval.ID, "apr_") || pending.Approval.Status != "PENDING" {
		t.Fatalf("pending approval = %+v", pending.Approval)
	}
	return pending.Approval.ID
}

func approvalStatus(t *testing.T, f *governedHTTPFixture, id string) string {
	t.Helper()
	status, body, _ := do(t, f.client, f.addr, http.MethodGet, "/v1/approvals/"+id, testReviewerToken(), "")
	if status != http.StatusOK {
		t.Fatalf("GET approval: %d %s", status, body)
	}
	var detail struct {
		Approval struct {
			Status string `json:"status"`
		} `json:"approval"`
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatal(err)
	}
	return detail.Approval.Status
}

func TestReviewerHTTPApprovalEnablesExactlyOneGovernedExecution(t *testing.T) {
	f := newGovernedHTTPFixture(t)
	agentToken := testToken(testSupportAgent)

	status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
	if status != http.StatusAccepted {
		t.Fatalf("pending execute: %d %s", status, body)
	}
	id := pendingApprovalID(t, body)
	if got := approvalStatus(t, f, id); got != "PENDING" {
		t.Fatalf("reviewer sees status %s, want PENDING", got)
	}
	if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("reviewer approve: %d %s", status, body)
	}
	if got := approvalStatus(t, f, id); got != "APPROVED" {
		t.Fatalf("reviewer sees status %s, want APPROVED", got)
	}

	status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
	if status != http.StatusOK {
		t.Fatalf("approved execute: %d %s", status, body)
	}
	var result struct {
		Approval *struct {
			Status string `json:"status"`
		} `json:"approval"`
		Execution *struct {
			Status string `json:"status"`
		} `json:"execution"`
	}
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	if result.Approval == nil || result.Approval.Status != "CONSUMED" ||
		result.Execution == nil || result.Execution.Status != "SUCCEEDED" {
		t.Fatalf("execute result = %s", body)
	}
	if got := approvalStatus(t, f, id); got != "CONSUMED" {
		t.Fatalf("reviewer sees status %s, want CONSUMED", got)
	}

	status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
	if status != http.StatusConflict || !strings.Contains(body, `"code":"APPROVAL_CONSUMED"`) {
		t.Fatalf("reused approval: %d %s", status, body)
	}
	if calls := f.spy.Calls(); calls != 1 {
		t.Fatalf("executor calls = %d, want 1", calls)
	}
	stored, err := f.approvals.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Consumed {
		t.Fatalf("shared approval manager status = %s, want CONSUMED", stored.Status)
	}
}

func TestReviewerHTTPOperationsNeverInvokeExecutor(t *testing.T) {
	f := newGovernedHTTPFixture(t)
	agentToken := testToken(testSupportAgent)

	status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
	if status != http.StatusAccepted {
		t.Fatalf("pending execute: %d %s", status, body)
	}
	approveID := pendingApprovalID(t, body)

	if status, body, _ := do(t, f.client, f.addr, http.MethodGet, "/v1/approvals", testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("list: %d %s", status, body)
	}
	if status, body, _ := do(t, f.client, f.addr, http.MethodGet, "/v1/approvals/"+approveID, testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("detail: %d %s", status, body)
	}
	if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+approveID+"/approve", testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, body)
	}

	status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
	if status != http.StatusAccepted {
		t.Fatalf("second pending execute: %d %s", status, body)
	}
	rejectID := pendingApprovalID(t, body)
	if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+rejectID+"/reject", testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("reject: %d %s", status, body)
	}

	if calls := f.spy.Calls(); calls != 0 {
		t.Fatalf("reviewer operations invoked the executor %d times", calls)
	}
}

type unavailableOwnership struct{}

func (unavailableOwnership) Owner(ctx context.Context, ref ownership.ResourceRef) (string, error) {
	return "", ownership.ErrUnavailable
}

func TestOwnershipHTTPDenialDoesNotExecute(t *testing.T) {
	provider, err := ownership.NewStaticProvider([]ownership.Entry{
		{ResourceType: "order", ResourceID: "ord_1", TenantID: "t_other"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newGovernedHTTPFixtureWithOwnership(t, provider)
	status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", testToken(testSupportAgent), refundCall(""))
	if status != http.StatusForbidden || !strings.Contains(body, `"code":"OWNERSHIP_DENIED"`) {
		t.Fatalf("ownership denial: %d %s", status, body)
	}
	if calls := f.spy.Calls(); calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}
}

func TestOwnershipHTTPProviderUnavailable(t *testing.T) {
	f := newGovernedHTTPFixtureWithOwnership(t, unavailableOwnership{})
	status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", testToken(testSupportAgent), refundCall(""))
	if status != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"OWNERSHIP_UNAVAILABLE"`) {
		t.Fatalf("ownership unavailable: %d %s", status, body)
	}
	if calls := f.spy.Calls(); calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}
}

type mutableOwnership struct {
	mu    sync.Mutex
	owner string
}

func (p *mutableOwnership) Owner(ctx context.Context, ref ownership.ResourceRef) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", ownership.ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.owner, nil
}

func (p *mutableOwnership) SetOwner(owner string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owner = owner
}

func TestReviewerHTTPApprovalThenChangedOwnershipDeniesExecution(t *testing.T) {
	provider := &mutableOwnership{owner: "t_acme"}
	f := newGovernedHTTPFixtureWithOwnership(t, provider)
	agentToken := testToken(testSupportAgent)

	status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(""))
	if status != http.StatusAccepted {
		t.Fatalf("pending execute: %d %s", status, body)
	}
	id := pendingApprovalID(t, body)
	if status, body, _ := do(t, f.client, f.addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), ""); status != http.StatusOK {
		t.Fatalf("reviewer approve: %d %s", status, body)
	}

	provider.SetOwner("t_other")
	status, body, _ = do(t, f.client, f.addr, http.MethodPost, "/v1/tool-calls/execute", agentToken, refundCall(id))
	if status != http.StatusForbidden || !strings.Contains(body, `"code":"OWNERSHIP_DENIED"`) {
		t.Fatalf("changed ownership execute: %d %s", status, body)
	}
	if got := approvalStatus(t, f, id); got != "APPROVED" {
		t.Fatalf("approval status = %s, want APPROVED", got)
	}
	if calls := f.spy.Calls(); calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}
}
