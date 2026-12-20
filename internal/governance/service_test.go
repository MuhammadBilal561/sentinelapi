package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

func testPrincipal(t *testing.T, agent string) authn.Principal {
	t.Helper()
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(len(agent)*17 + i*13 + 5)
	}
	key, err := authn.GenerateKey(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := authn.New([]authn.KeyEntry{{AgentID: agent, KeyID: key.ID, Hash: key.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := authenticator.Authenticate(key.Token)
	if err != nil {
		t.Fatal(err)
	}
	return principal
}

func exampleRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	reg, err := registry.Load(filepath.Join("..", "..", "examples", "config", "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func testPolicy(t *testing.T, reg *registry.Registry, agents ...string) *policy.Engine {
	t.Helper()
	names := reg.Names()
	mappings := make([]policy.ToolTenantField, 0, len(names))
	for _, name := range names {
		mappings = append(mappings, policy.ToolTenantField{ToolName: name, Field: "tenant_id"})
	}
	entries := make([]policy.AgentPolicy, 0, len(agents))
	for _, agent := range agents {
		entries = append(entries, policy.AgentPolicy{AgentID: agent, AllowedTenants: []string{"t_acme"}})
	}
	engine, err := policy.New(policy.Config{
		Version:          1,
		ToolTenantFields: mappings,
		Agents:           entries,
	}, reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func testLedger(t *testing.T, capacity int) *audit.Ledger {
	t.Helper()
	ledger, err := audit.New(audit.Config{Capacity: capacity})
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

func testApprovals(t *testing.T, ledger *audit.Ledger, capacity int) *approval.Manager {
	t.Helper()
	manager, err := approval.New(approval.Config{Capacity: capacity, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func testOwnership(t *testing.T) ownership.Provider {
	t.Helper()
	provider, err := ownership.NewStaticProvider([]ownership.Entry{
		{ResourceType: "order", ResourceID: "ord_1", TenantID: "t_acme"},
		{ResourceType: "order", ResourceID: "ord_1001", TenantID: "t_acme"},
		{ResourceType: "order", ResourceID: "ord_1042", TenantID: "t_acme"},
		{ResourceType: "order", ResourceID: "ord_owned", TenantID: "t_acme"},
		{ResourceType: "order", ResourceID: "ord_dual", TenantID: "t_acme"},
		{ResourceType: "account", ResourceID: "acct_1", TenantID: "t_acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func testService(t *testing.T, reg *registry.Registry, pol *policy.Engine, execs *executor.Registry, ledger *audit.Ledger, approvals *approval.Manager) *Service {
	t.Helper()
	return testServiceWithOwnership(t, reg, pol, execs, ledger, approvals, testOwnership(t))
}

func testServiceWithOwnership(t *testing.T, reg *registry.Registry, pol *policy.Engine, execs *executor.Registry, ledger *audit.Ledger, approvals *approval.Manager, owner ownership.Provider) *Service {
	t.Helper()
	svc, err := New(Config{Registry: reg, Policy: pol, Approvals: approvals, Executors: execs, Ownership: owner, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func standardService(t *testing.T) (*Service, *audit.Ledger, *approval.Manager) {
	t.Helper()
	reg := exampleRegistry(t)
	pol := testPolicy(t, reg, "reader_bot", "support_bot")
	ledger := testLedger(t, 100)
	approvals := testApprovals(t, ledger, 100)
	execs, err := executor.NewMockRegistry()
	if err != nil {
		t.Fatal(err)
	}
	return testService(t, reg, pol, execs, ledger, approvals), ledger, approvals
}

func eventTypes(ledger *audit.Ledger) []audit.EventType {
	records := ledger.Snapshot()
	types := make([]audit.EventType, len(records))
	for i, rec := range records {
		types[i] = rec.Event.Type
	}
	return types
}

func containsEvent(types []audit.EventType, want audit.EventType) bool {
	for _, got := range types {
		if got == want {
			return true
		}
	}
	return false
}

func TestNewValidatesDependenciesAndExecutors(t *testing.T) {
	reg := exampleRegistry(t)
	pol := testPolicy(t, reg, "reader_bot")
	ledger := testLedger(t, 10)
	approvals := testApprovals(t, ledger, 10)
	execs, err := executor.NewMockRegistry()
	if err != nil {
		t.Fatal(err)
	}
	own := testOwnership(t)
	for name, cfg := range map[string]Config{
		"no registry":  {Policy: pol, Approvals: approvals, Executors: execs, Ownership: own, Audit: ledger},
		"no policy":    {Registry: reg, Approvals: approvals, Executors: execs, Ownership: own, Audit: ledger},
		"no approvals": {Registry: reg, Policy: pol, Executors: execs, Ownership: own, Audit: ledger},
		"no executors": {Registry: reg, Policy: pol, Approvals: approvals, Ownership: own, Audit: ledger},
		"no ownership": {Registry: reg, Policy: pol, Approvals: approvals, Executors: execs, Audit: ledger},
		"no audit":     {Registry: reg, Policy: pol, Approvals: approvals, Executors: execs, Ownership: own},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: error = %v, want ErrInvalidConfig", name, err)
		}
	}
	emptyExecs, err := executor.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Registry: reg, Policy: pol, Approvals: approvals, Executors: emptyExecs, Ownership: own, Audit: ledger}); !errors.Is(err, ErrUnknownExecutor) {
		t.Fatalf("empty executor registry error = %v, want ErrUnknownExecutor", err)
	}
	if _, err := New(Config{Registry: reg, Policy: pol, Approvals: approvals, Executors: execs, Ownership: own, Audit: ledger}); err != nil {
		t.Fatalf("valid config: %v", err)
	}
}

func TestEvaluateIsSideEffectFree(t *testing.T) {
	svc, ledger, _ := standardService(t)
	got, err := svc.Evaluate(EvaluateRequest{
		Principal: testPrincipal(t, "support_bot"),
		ToolName:  "payments.refund",
		Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != OutcomeRequireApproval || got.Reason != string(policy.ReasonApprovalRequired) {
		t.Fatalf("evaluation = %+v", got)
	}
	types := eventTypes(ledger)
	if len(types) != 1 || types[0] != audit.EventPolicyApprovalRequired {
		t.Fatalf("events = %v, want only the policy decision", types)
	}
	if containsEvent(types, audit.EventApprovalRequested) {
		t.Fatal("evaluate created an approval")
	}
}

func TestEvaluateDeniesUngrantedTenant(t *testing.T) {
	svc, _, _ := standardService(t)
	got, err := svc.Evaluate(EvaluateRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "orders.lookup",
		Arguments: map[string]any{"tenant_id": "t_other", "order_id": "ord_1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != OutcomeDeny || got.Reason != string(policy.ReasonTenantNotAllowed) {
		t.Fatalf("evaluation = %+v", got)
	}
}

func TestExecuteAllowedReadAuditsAndRuns(t *testing.T) {
	svc, ledger, _ := standardService(t)
	got, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "orders.lookup",
		Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1042"},
		RequestID: "req_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != OutcomeAllow || got.Output["operation"] != "orders.lookup" {
		t.Fatalf("result = %+v", got)
	}
	types := eventTypes(ledger)
	for _, want := range []audit.EventType{audit.EventPolicyAllowed, audit.EventExecutionStarted, audit.EventExecutionSucceeded} {
		if !containsEvent(types, want) {
			t.Errorf("missing %s in %v", want, types)
		}
	}
}

func TestExecuteWriteCreatesApprovalAndRunsAfterApproval(t *testing.T) {
	svc, ledger, approvals := standardService(t)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	req := ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args, RequestID: "req_1", IdempotencyKey: "idem_1"}

	pending, err := svc.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if pending.Decision != OutcomeRequireApproval || pending.Approval == nil {
		t.Fatalf("pending result = %+v", pending)
	}
	id := pending.Approval.ID
	storedPending, err := approvals.Get(id)
	if err != nil || storedPending.BindingFingerprint == "" {
		t.Fatalf("governance-created approval is unbound: %+v, %v", storedPending, err)
	}
	reviewer, err := approval.NewReviewer("reviewer_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	req.ApprovalID = id
	done, err := svc.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if done.Decision != OutcomeRequireApproval || !done.Executed ||
		done.Approval == nil || done.Approval.Status != string(approval.Consumed) ||
		done.Output["refund_status"] != "refund_simulated" {
		t.Fatalf("approved result = %+v", done)
	}
	if _, err := svc.Execute(context.Background(), req); !errors.Is(err, approval.ErrConsumed) {
		t.Fatalf("second consumption error = %v, want ErrConsumed", err)
	}
	types := eventTypes(ledger)
	for _, want := range []audit.EventType{
		audit.EventPolicyApprovalRequired, audit.EventApprovalRequested, audit.EventApprovalApproved,
		audit.EventApprovalConsumed, audit.EventExecutionStarted, audit.EventExecutionSucceeded,
	} {
		if !containsEvent(types, want) {
			t.Errorf("missing %s in %v", want, types)
		}
	}
}

func TestDenyHappensBeforeApprovalConsumption(t *testing.T) {
	svc, _, approvals := standardService(t)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := approvals.Approve(pending.Approval.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	deniedArgs := map[string]any{"tenant_id": "t_other", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: deniedArgs, ApprovalID: pending.Approval.ID,
	})
	if code, ok := CodeOf(err); !ok || code != CodePolicyDenied {
		t.Fatalf("error = %v, want POLICY_DENIED", err)
	}
	if _, err := approvals.Get(pending.Approval.ID); err != nil {
		t.Fatalf("approval was disturbed by a denied request: %v", err)
	}
}

func TestApprovalMustMatchTheExactAction(t *testing.T) {
	svc, _, approvals := standardService(t)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := approvals.Approve(pending.Approval.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	changed := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("501"), "reason": "x"}
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: changed, ApprovalID: pending.Approval.ID,
	})
	if code, ok := CodeOf(err); !ok || code != CodeApprovalMismatch {
		t.Fatalf("error = %v, want APPROVAL_MISMATCH", err)
	}
	done, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	if err != nil || done.Output["refund_status"] != "refund_simulated" {
		t.Fatalf("matching retry = %+v, %v", done, err)
	}
}

func TestApprovalForAnAllowedCallIsRejected(t *testing.T) {
	svc, _, approvals := standardService(t)
	support := testPrincipal(t, "support_bot")
	refundArgs := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: support, ToolName: "payments.refund", Arguments: refundArgs})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"), ToolName: "orders.lookup",
		Arguments:  map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"},
		ApprovalID: pending.Approval.ID,
	})
	if code, ok := CodeOf(err); !ok || code != CodeApprovalNotRequired {
		t.Fatalf("error = %v, want APPROVAL_NOT_REQUIRED", err)
	}
	if _, err := approvals.Get(pending.Approval.ID); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteArgumentsAreDeepCopied(t *testing.T) {
	const doc = `{"registry_version":1,"tools":[{
		"name":"test.mutate","version":1,"risk":"read","executor":"test.mutate",
		"review_fields":[],"audit_fields":[],"resource":{"mode":"none"},
		"args_schema":{"type":"object","additionalProperties":false,
			"properties":{
				"tenant_id":{"type":"string"},
				"value":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]},
				"list":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]}}
			},"required":["tenant_id","value","list"]}}]}`
	reg, err := registry.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	mutating := &mutatingExecutor{}
	execs, err := executor.NewRegistry(executor.Registration{ID: "test.mutate", Executor: mutating})
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(t, reg, "reader_bot")
	ledger := testLedger(t, 10)
	approvals := testApprovals(t, ledger, 10)
	svc := testService(t, reg, pol, execs, ledger, approvals)
	args := map[string]any{
		"tenant_id": "t_acme",
		"value":     map[string]any{"n": json.Number("1")},
		"list":      []any{map[string]any{"n": json.Number("2")}},
	}
	if _, err := svc.Execute(context.Background(), ExecuteRequest{Principal: testPrincipal(t, "reader_bot"), ToolName: "test.mutate", Arguments: args}); err != nil {
		t.Fatal(err)
	}
	if !mutating.called {
		t.Fatal("executor was not called")
	}
	if got := args["value"].(map[string]any)["n"]; got != json.Number("1") {
		t.Errorf("nested argument was mutated: %v", got)
	}
	if got := args["list"].([]any)[0].(map[string]any)["n"]; got != json.Number("2") {
		t.Errorf("array argument was mutated: %v", got)
	}
}

func TestExecutionFailuresAreClassified(t *testing.T) {
	const doc = `{"registry_version":1,"tools":[{
		"name":"test.fail","version":1,"risk":"read","executor":"test.fail",
		"review_fields":[],"audit_fields":[],"resource":{"mode":"none"},
		"args_schema":{"type":"object","additionalProperties":false,
			"properties":{"tenant_id":{"type":"string"}},"required":["tenant_id"]}}]}`
	reg, err := registry.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(t, reg, "reader_bot")
	ledger := testLedger(t, 10)
	approvals := testApprovals(t, ledger, 10)
	execs, err := executor.NewRegistry(executor.Registration{ID: "test.fail", Executor: failingExecutor{}})
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, reg, pol, execs, ledger, approvals)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"), ToolName: "test.fail",
		Arguments: map[string]any{"tenant_id": "t_acme"},
	})
	if code, ok := CodeOf(err); !ok || code != CodeExecutionFailed {
		t.Fatalf("error = %v, want EXECUTION_FAILED", err)
	}
	if !containsEvent(eventTypes(ledger), audit.EventExecutionFailed) {
		t.Fatal("failed execution was not audited")
	}
}

func TestAuditFailuresAreFailClosed(t *testing.T) {
	principal := testPrincipal(t, "reader_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1"}
	reg := exampleRegistry(t)
	pol := testPolicy(t, reg, "reader_bot")
	execs, err := executor.NewMockRegistry()
	if err != nil {
		t.Fatal(err)
	}

	ledger := testLedger(t, 1)
	svc := testService(t, reg, pol, execs, ledger, testApprovals(t, ledger, 10))
	_, err = svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "orders.lookup", Arguments: args})
	if code, ok := CodeOf(err); !ok || code != CodeAuditUnavailable {
		t.Fatalf("pre-execution audit failure = %v, want AUDIT_UNAVAILABLE", err)
	}

	ledger = testLedger(t, 3)
	svc = testService(t, reg, pol, execs, ledger, testApprovals(t, ledger, 10))
	_, err = svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "orders.lookup", Arguments: args})
	if code, ok := CodeOf(err); !ok || code != CodeExecutionOutcomeUnknown {
		t.Fatalf("post-execution audit failure = %v, want EXECUTION_OUTCOME_UNKNOWN", err)
	}
}

func TestPolicyDenyIsAudited(t *testing.T) {
	svc, ledger, _ := standardService(t)
	got, err := svc.Evaluate(EvaluateRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "orders.lookup",
		Arguments: map[string]any{"tenant_id": "t_other", "order_id": "ord_1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != OutcomeDeny || got.Reason != string(policy.ReasonTenantNotAllowed) {
		t.Fatalf("evaluation = %+v", got)
	}
	types := eventTypes(ledger)
	if len(types) != 1 || types[0] != audit.EventPolicyDenied {
		t.Fatalf("events = %v", types)
	}
}

type mutatingExecutor struct {
	called bool
}

func (m *mutatingExecutor) Execute(ctx context.Context, in executor.Input) (executor.Result, error) {
	m.called = true
	in.Arguments["value"].(map[string]any)["n"] = json.Number("999")
	in.Arguments["list"].([]any)[0].(map[string]any)["n"] = json.Number("999")
	return executor.Result{Output: map[string]any{"ok": true}}, nil
}

type failingExecutor struct{}

func (failingExecutor) Execute(ctx context.Context, in executor.Input) (executor.Result, error) {
	return executor.Result{}, executor.ErrInternal
}
