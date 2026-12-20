package governance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

type spyExecutor struct {
	mu     sync.Mutex
	calls  int
	inputs []executor.Input
	err    error
}

func (s *spyExecutor) Execute(ctx context.Context, in executor.Input) (executor.Result, error) {
	s.mu.Lock()
	s.calls++
	copied := in
	copied.Arguments = cloneMap(in.Arguments)
	s.inputs = append(s.inputs, copied)
	err := s.err
	s.mu.Unlock()
	if err != nil {
		return executor.Result{}, err
	}
	return executor.Result{Output: map[string]any{"ok": true}}, nil
}

func (s *spyExecutor) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *spyExecutor) LastInput() executor.Input {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inputs[len(s.inputs)-1]
}

type deterministicClock struct {
	mu  sync.Mutex
	now time.Time
}

func newDeterministicClock() *deterministicClock {
	return &deterministicClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *deterministicClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *deterministicClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testToolRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	const tools = `{"registry_version":1,"tools":[
		{"name":"test.read","version":1,"risk":"read","executor":"test.spy",
		 "review_fields":[],"audit_fields":[],"resource":{"mode":"none"},
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{"tenant_id":{"type":"string"}},"required":["tenant_id"]}},
		{"name":"test.write","version":1,"risk":"write","executor":"test.spy",
		 "review_fields":[],"audit_fields":[],"resource":{"mode":"none"},
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{
				"tenant_id":{"type":"string"},
				"value":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]},
				"list":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]}}
			},"required":["tenant_id"]}},
		{"name":"test.owned","version":1,"risk":"write","executor":"test.spy",
		 "review_fields":[],"audit_fields":[],
		 "resource":{"mode":"owned","type":"order","id_field":"order_id","tenant_field":"tenant_id"},
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{
				"tenant_id":{"type":"string"},
				"order_id":{"type":"string"},
				"value":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]},
				"list":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]}}
			},"required":["tenant_id","order_id"]}},
		{"name":"test.dual","version":1,"risk":"write","executor":"test.spy",
		 "review_fields":[],"audit_fields":[],
		 "resource":{"mode":"owned","type":"order","id_field":"order_id","tenant_field":"review_tenant"},
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{"tenant_id":{"type":"string"},"review_tenant":{"type":"string"},"order_id":{"type":"string"}},
			"required":["tenant_id","review_tenant","order_id"]}}
	]}`
	reg, err := registry.Parse([]byte(tools))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func integrationService(t *testing.T, exec executor.Executor, ledgerCapacity int, clock *deterministicClock) (*Service, *audit.Ledger, *approval.Manager) {
	t.Helper()
	return integrationServiceWithOwnership(t, exec, ledgerCapacity, clock, testOwnership(t))
}

func integrationServiceWithOwnership(t *testing.T, exec executor.Executor, ledgerCapacity int, clock *deterministicClock, owner ownership.Provider) (*Service, *audit.Ledger, *approval.Manager) {
	t.Helper()
	reg := testToolRegistry(t)
	pol := testPolicy(t, reg, "reader_bot", "support_bot")
	ledger, err := audit.New(audit.Config{Capacity: ledgerCapacity})
	if err != nil {
		t.Fatal(err)
	}
	approvalConfig := approval.Config{Capacity: 100, Audit: ledger}
	if clock != nil {
		approvalConfig.Now = clock.Now
	}
	approvals, err := approval.New(approvalConfig)
	if err != nil {
		t.Fatal(err)
	}
	execs, err := executor.NewRegistry(executor.Registration{ID: "test.spy", Executor: exec})
	if err != nil {
		t.Fatal(err)
	}
	return testServiceWithOwnership(t, reg, pol, execs, ledger, approvals, owner), ledger, approvals
}

func assertEventTypes(t *testing.T, ledger *audit.Ledger, want ...audit.EventType) {
	t.Helper()
	got := eventTypes(ledger)
	if !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func createPending(t *testing.T, approvals *approval.Manager, action approval.Action, ttl time.Duration) approval.Approval {
	t.Helper()
	return createPendingWithBinding(t, approvals, action, ttl, authorizationBindingForTest(action))
}

func authorizationBindingForTest(action approval.Action) approval.AuthorizationBinding {
	tenant := "t_acme"
	if value, ok := action.Arguments["tenant_id"].(string); ok {
		tenant = value
	}
	return approval.AuthorizationBinding{
		ToolName: action.Tool.Name, AuthorizedTenant: tenant, PolicyTenantField: "tenant_id",
		PolicyOutcome: policy.OutcomeRequireApproval,
		Resource: approval.ResourceBinding{
			Mode: approval.ResourceMode(action.Tool.Resource.Mode), Type: action.Tool.Resource.Type,
			IDField: action.Tool.Resource.IDField, TenantField: action.Tool.Resource.TenantField,
		},
	}
}

func createPendingWithBinding(t *testing.T, approvals *approval.Manager, action approval.Action, ttl time.Duration, binding approval.AuthorizationBinding) approval.Approval {
	t.Helper()
	created, err := approvals.Create(approval.Request{
		Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired, TenantID: binding.AuthorizedTenant, TenantField: binding.PolicyTenantField},
		Action:   action,
		TTL:      ttl,
		Binding:  &binding,
	})
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func approve(t *testing.T, approvals *approval.Manager, id string) {
	t.Helper()
	reviewer, err := approval.NewReviewer("reviewer_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
}

func reject(t *testing.T, approvals *approval.Manager, id string) {
	t.Helper()
	reviewer, err := approval.NewReviewer("reviewer_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Reject(id, reviewer); err != nil {
		t.Fatal(err)
	}
}

func actionForTool(t *testing.T, reg *registry.Registry, toolName string, principal authn.Principal, args map[string]any) approval.Action {
	t.Helper()
	tool, ok := reg.Tool(toolName)
	if !ok {
		t.Fatalf("tool %s is not registered", toolName)
	}
	return approval.Action{Principal: principal, Tool: tool, Arguments: args}
}

func requireCode(t *testing.T, err error, want ErrorCode) {
	t.Helper()
	got, ok := CodeOf(err)
	if !ok || got != want {
		t.Fatalf("error = %v, want %s", err, want)
	}
}

func TestDenyNeverInvokesExecutor(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, _ := integrationService(t, spy, 100, nil)
	_, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "test.read",
		Arguments: map[string]any{"tenant_id": "t_other"},
	})
	requireCode(t, err, CodePolicyDenied)
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyDenied)
}

func TestRequireApprovalDoesNotInvokeExecutor(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, _ := integrationService(t, spy, 100, nil)
	result, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "support_bot"),
		ToolName:  "test.write",
		Arguments: map[string]any{"tenant_id": "t_acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Executed || result.Approval == nil || result.Approval.Status != string(approval.Pending) {
		t.Fatalf("result = %+v", result)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyApprovalRequired, audit.EventApprovalRequested)
}

func TestApprovedActionInvokesExecutorExactlyOnce(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, approvals := integrationService(t, spy, 100, nil)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	result, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Executed || result.Approval == nil || result.Approval.Status != string(approval.Consumed) {
		t.Fatalf("result = %+v", result)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired,
		audit.EventApprovalConsumed, audit.EventExecutionStarted,
		audit.EventExecutionSucceeded)
}

func TestConcurrentExecuteWithSameApprovalInvokesExecutorOnce(t *testing.T) {
	spy := &spyExecutor{}
	svc, _, approvals := integrationService(t, spy, 1000, nil)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)

	const attempts = 12
	results := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
			})
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		requireCode(t, err, CodeApprovalConsumed)
	}
	if successes != 1 {
		t.Fatalf("successful attempts = %d, want 1", successes)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
}

func TestConcurrentApprovedExecutionWithOwnership(t *testing.T) {
	spy := &spyExecutor{}
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, approvals := integrationServiceWithOwnership(t, spy, 1000, nil, provider)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_owned"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.owned", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)

	const attempts = 12
	start := make(chan struct{})
	results := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: principal, ToolName: "test.owned", Arguments: args, ApprovalID: pending.Approval.ID,
			})
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		requireCode(t, err, CodeApprovalConsumed)
	}
	if successes != 1 {
		t.Fatalf("successful attempts = %d, want 1", successes)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	if provider.Calls() < attempts {
		t.Fatalf("ownership calls = %d, want at least %d", provider.Calls(), attempts)
	}
	counts := map[audit.EventType]int{}
	for _, rec := range ledger.Snapshot() {
		counts[rec.Event.Type]++
	}
	for _, eventType := range []audit.EventType{audit.EventApprovalConsumed, audit.EventExecutionStarted, audit.EventExecutionSucceeded} {
		if counts[eventType] != 1 {
			t.Fatalf("%s count = %d, want 1; all counts: %v", eventType, counts[eventType], counts)
		}
	}
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Consumed {
		t.Fatalf("approval status = %s, want CONSUMED", stored.Status)
	}
}

func TestApprovedActionRejectionCases(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal)
		want    ErrorCode
	}{
		{
			name: "another authenticated agent",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				created := createPending(t, approvals, actionForTool(t, reg, "test.write", testPrincipal(t, "support_bot"), args), 0)
				approve(t, approvals, created.ID)
				return created.ID, testPrincipal(t, "reader_bot")
			},
			want: CodeApprovalMismatch,
		},
		{
			name: "expired approval",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				principal := testPrincipal(t, "support_bot")
				created := createPending(t, approvals, actionForTool(t, reg, "test.write", principal, args), time.Minute)
				approve(t, approvals, created.ID)
				clock.Advance(time.Minute)
				return created.ID, principal
			},
			want: CodeApprovalExpired,
		},
		{
			name: "rejected approval",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				principal := testPrincipal(t, "support_bot")
				created := createPending(t, approvals, actionForTool(t, reg, "test.write", principal, args), 0)
				reject(t, approvals, created.ID)
				return created.ID, principal
			},
			want: CodeApprovalRejected,
		},
		{
			name: "changed tool version",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				principal := testPrincipal(t, "support_bot")
				action := actionForTool(t, reg, "test.write", principal, args)
				action.Tool.Version = 2
				created := createPending(t, approvals, action, 0)
				approve(t, approvals, created.ID)
				return created.ID, principal
			},
			want: CodeApprovalMismatch,
		},
		{
			name: "changed tool risk",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				principal := testPrincipal(t, "support_bot")
				action := actionForTool(t, reg, "test.write", principal, args)
				action.Tool.Risk = registry.RiskRead
				created := createPending(t, approvals, action, 0)
				approve(t, approvals, created.ID)
				return created.ID, principal
			},
			want: CodeApprovalMismatch,
		},
		{
			name: "changed executor identity",
			prepare: func(t *testing.T, approvals *approval.Manager, clock *deterministicClock, reg *registry.Registry, args map[string]any) (string, authn.Principal) {
				principal := testPrincipal(t, "support_bot")
				action := actionForTool(t, reg, "test.write", principal, args)
				action.Tool.Executor = "test.other"
				created := createPending(t, approvals, action, 0)
				approve(t, approvals, created.ID)
				return created.ID, principal
			},
			want: CodeApprovalMismatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyExecutor{}
			clock := newDeterministicClock()
			svc, _, approvals := integrationService(t, spy, 100, clock)
			reg := testToolRegistry(t)
			args := map[string]any{"tenant_id": "t_acme"}
			id, principal := tc.prepare(t, approvals, clock, reg, args)
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: id,
			})
			requireCode(t, err, tc.want)
			if spy.Calls() != 0 {
				t.Fatalf("executor calls = %d, want 0", spy.Calls())
			}
		})
	}
}

func TestApprovedExecutionRejectsChangedAuthorizationBinding(t *testing.T) {
	cases := map[string]func(*approval.AuthorizationBinding){
		"authorized tenant":   func(b *approval.AuthorizationBinding) { b.AuthorizedTenant = "t_other" },
		"policy tenant field": func(b *approval.AuthorizationBinding) { b.PolicyTenantField = "account_tenant" },
		"resource mode": func(b *approval.AuthorizationBinding) {
			b.Resource = approval.ResourceBinding{Mode: approval.ResourceNone}
		},
		"resource id field":     func(b *approval.AuthorizationBinding) { b.Resource.IDField = "account_id" },
		"resource tenant field": func(b *approval.AuthorizationBinding) { b.Resource.TenantField = "owner_tenant" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			spy := &spyExecutor{}
			clock := newDeterministicClock()
			svc, ledger, approvals := integrationService(t, spy, 100, clock)
			reg := testToolRegistry(t)
			principal := testPrincipal(t, "support_bot")
			args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_owned"}
			action := actionForTool(t, reg, "test.owned", principal, args)
			binding := authorizationBindingForTest(action)
			mutate(&binding)
			created := createPendingWithBinding(t, approvals, action, 0, binding)
			approve(t, approvals, created.ID)
			consumedBefore := 0
			for _, rec := range ledger.Snapshot() {
				if rec.Event.Type == audit.EventApprovalConsumed {
					consumedBefore++
				}
			}
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: principal, ToolName: "test.owned", Arguments: args, ApprovalID: created.ID,
			})
			requireCode(t, err, CodeApprovalMismatch)
			if spy.Calls() != 0 {
				t.Fatalf("executor calls = %d, want 0", spy.Calls())
			}
			stored, err := approvals.Get(created.ID)
			if err != nil || stored.Status != approval.Approved {
				t.Fatalf("status = %s, %v", stored.Status, err)
			}
			consumedAfter := 0
			for _, rec := range ledger.Snapshot() {
				if rec.Event.Type == audit.EventApprovalConsumed {
					consumedAfter++
				}
			}
			if consumedAfter != consumedBefore {
				t.Fatal("binding mismatch appended a consumption event")
			}
		})
	}

	t.Run("invalid outcome fails binding", func(t *testing.T) {
		spy := &spyExecutor{}
		clock := newDeterministicClock()
		_, ledger, approvals := integrationService(t, spy, 100, clock)
		reg := testToolRegistry(t)
		principal := testPrincipal(t, "support_bot")
		args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_owned"}
		action := actionForTool(t, reg, "test.owned", principal, args)
		binding := authorizationBindingForTest(action)
		binding.PolicyOutcome = policy.OutcomeAllow
		_, err := approvals.Create(approval.Request{
			Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired},
			Action:   action, Binding: &binding,
		})
		if !errors.Is(err, approval.ErrInvalidBinding) {
			t.Fatalf("error = %v, want ErrInvalidBinding", err)
		}
		if ledger.Len() != 0 {
			t.Fatal("invalid binding appended an audit event")
		}
	})
}
func TestApprovalConsumptionThenStartedAuditFailure(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, approvals := integrationService(t, spy, 5, nil)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeAuditUnavailable)
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Consumed {
		t.Fatalf("approval status = %s, want CONSUMED", stored.Status)
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired,
		audit.EventApprovalConsumed)
}

func TestApprovalConsumptionThenExecutorFailure(t *testing.T) {
	spy := &spyExecutor{err: executor.ErrInternal}
	svc, ledger, approvals := integrationService(t, spy, 100, nil)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeExecutionFailed)
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Consumed {
		t.Fatalf("approval status = %s, want CONSUMED", stored.Status)
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired,
		audit.EventApprovalConsumed, audit.EventExecutionStarted,
		audit.EventExecutionFailed)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeApprovalConsumed)
}

func TestSuccessfulExecutionThenSuccessAuditFailure(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, approvals := integrationService(t, spy, 6, nil)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeExecutionOutcomeUnknown)
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Consumed {
		t.Fatalf("approval status = %s, want CONSUMED", stored.Status)
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired,
		audit.EventApprovalConsumed, audit.EventExecutionStarted)
}

func TestPreExecutionAuditFailurePreventsExecutor(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, _ := integrationService(t, spy, 1, nil)
	_, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "test.read",
		Arguments: map[string]any{"tenant_id": "t_acme"},
	})
	requireCode(t, err, CodeAuditUnavailable)
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyAllowed)
}

func TestOversizedReviewDataFailsBeforeApprovalCreation(t *testing.T) {
	const doc = `{"registry_version":1,"tools":[{
		"name":"test.review","version":1,"risk":"write","executor":"test.spy",
		"review_fields":["reason"],"audit_fields":[],"resource":{"mode":"none"},
		"args_schema":{"type":"object","additionalProperties":false,
			"properties":{"tenant_id":{"type":"string"},"reason":{"type":"string"}},"required":["tenant_id","reason"]}}]}`
	reg, err := registry.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyExecutor{}
	pol := testPolicy(t, reg, "support_bot")
	ledger, err := audit.New(audit.Config{Capacity: 100})
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.New(approval.Config{Capacity: 100, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	execs, err := executor.NewRegistry(executor.Registration{ID: "test.spy", Executor: spy})
	if err != nil {
		t.Fatal(err)
	}
	svc := testService(t, reg, pol, execs, ledger, approvals)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "support_bot"),
		ToolName:  "test.review",
		Arguments: map[string]any{"tenant_id": "t_acme", "reason": strings.Repeat("a", approval.MaxReviewDataBytes)},
	})
	requireCode(t, err, CodeReviewDataTooLarge)
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyApprovalRequired)
}
func TestAllowedReadEventOrder(t *testing.T) {
	spy := &spyExecutor{}
	svc, ledger, _ := integrationService(t, spy, 100, nil)
	if _, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "test.read",
		Arguments: map[string]any{"tenant_id": "t_acme"},
	}); err != nil {
		t.Fatal(err)
	}
	assertEventTypes(t, ledger, audit.EventPolicyAllowed, audit.EventExecutionStarted, audit.EventExecutionSucceeded)
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
}

type blockingAuditClock struct {
	mu      sync.Mutex
	armed   bool
	blocked chan struct{}
	release chan struct{}
	now     time.Time
}

func newBlockingAuditClock() *blockingAuditClock {
	return &blockingAuditClock{
		blocked: make(chan struct{}),
		release: make(chan struct{}),
		now:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func (c *blockingAuditClock) Arm() {
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
}

func (c *blockingAuditClock) Now() time.Time {
	c.mu.Lock()
	if c.armed {
		c.armed = false
		c.mu.Unlock()
		close(c.blocked)
		<-c.release
		return c.now
	}
	c.mu.Unlock()
	return c.now
}

func TestOwnershipAwareArgumentMutationAfterEntryCannotChangeCheckedOrDispatchedAction(t *testing.T) {
	reg := testToolRegistry(t)
	pol := testPolicy(t, reg, "support_bot")
	clock := newBlockingAuditClock()
	ledger, err := audit.New(audit.Config{Capacity: 100, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.New(approval.Config{Capacity: 100, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyExecutor{}
	execs, err := executor.NewRegistry(executor.Registration{ID: "test.spy", Executor: spy})
	if err != nil {
		t.Fatal(err)
	}
	provider := &trackingOwnership{owner: "t_acme"}
	svc := testServiceWithOwnership(t, reg, pol, execs, ledger, approvals, provider)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{
		"tenant_id": "t_acme",
		"order_id":  "ord_owned",
		"value":     map[string]any{"n": json.Number("1")},
		"list":      []any{map[string]any{"n": json.Number("2")}},
	}
	tool, _ := reg.Tool("test.owned")
	wantFingerprint, err := approval.ComputeFingerprint(approval.Action{Principal: principal, Tool: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.owned", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	storedBefore, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedBefore.Fingerprint != wantFingerprint {
		t.Fatalf("approval fingerprint = %s, want %s", storedBefore.Fingerprint, wantFingerprint)
	}
	approve(t, approvals, pending.Approval.ID)

	clock.Arm()
	type outcome struct {
		result ExecuteResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := svc.Execute(context.Background(), ExecuteRequest{
			Principal: principal, ToolName: "test.owned", Arguments: args, ApprovalID: pending.Approval.ID,
		})
		done <- outcome{result: result, err: err}
	}()

	select {
	case <-clock.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("execution did not reach the blocked audit append")
	}
	args["tenant_id"] = "t_other"
	args["order_id"] = "ord_other"
	args["value"].(map[string]any)["n"] = json.Number("999")
	args["list"].([]any)[0].(map[string]any)["n"] = json.Number("999")
	close(clock.release)

	got := <-done
	if got.err != nil {
		t.Fatalf("execution after caller mutation: %v", got.err)
	}
	if !got.result.Executed || got.result.Approval == nil || got.result.Approval.Status != string(approval.Consumed) {
		t.Fatalf("result = %+v", got.result)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	dispatched := spy.LastInput().Arguments
	if got := dispatched["tenant_id"]; got != "t_acme" {
		t.Fatalf("dispatched tenant = %v, want t_acme", got)
	}
	if got := dispatched["order_id"]; got != "ord_owned" {
		t.Fatalf("dispatched resource ID = %v, want ord_owned", got)
	}
	if got := dispatched["value"].(map[string]any)["n"]; got != json.Number("1") {
		t.Fatalf("dispatched nested value = %v, want 1", got)
	}
	if got := dispatched["list"].([]any)[0].(map[string]any)["n"]; got != json.Number("2") {
		t.Fatalf("dispatched array value = %v, want 2", got)
	}
	if got := provider.Last(); got != (ownership.ResourceRef{Type: "order", ID: "ord_owned"}) {
		t.Fatalf("ownership checked %+v, want the original resource", got)
	}
	storedAfter, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedAfter.Fingerprint != wantFingerprint {
		t.Fatalf("approval fingerprint changed to %s", storedAfter.Fingerprint)
	}
}

type trackingOwnership struct {
	mu    sync.Mutex
	owner string
	err   error
	calls int
	last  ownership.ResourceRef
}

func (p *trackingOwnership) Owner(ctx context.Context, ref ownership.ResourceRef) (string, error) {
	if ctx == nil {
		return "", ownership.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return "", ownership.ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.last = ref
	if p.err != nil {
		return "", p.err
	}
	if p.owner == "" {
		return "", ownership.ErrNotFound
	}
	return p.owner, nil
}

func (p *trackingOwnership) SetOwner(owner string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owner = owner
	p.err = nil
}

func (p *trackingOwnership) SetError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}

func (p *trackingOwnership) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *trackingOwnership) Last() ownership.ResourceRef {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

func exampleGovernance(t *testing.T, provider ownership.Provider, ledgerCapacity int) (*Service, *audit.Ledger, *approval.Manager, *spyExecutor) {
	t.Helper()
	reg := exampleRegistry(t)
	pol := testPolicy(t, reg, "reader_bot", "support_bot")
	ledger, err := audit.New(audit.Config{Capacity: ledgerCapacity})
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := approval.New(approval.Config{Capacity: 100, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyExecutor{}
	execs, err := executor.NewRegistry(
		executor.Registration{ID: executor.MockOrdersID, Executor: spy},
		executor.Registration{ID: executor.MockPaymentsID, Executor: spy},
		executor.Registration{ID: executor.MockAccountsID, Executor: spy},
	)
	if err != nil {
		t.Fatal(err)
	}
	return testServiceWithOwnership(t, reg, pol, execs, ledger, approvals, provider), ledger, approvals, spy
}

func TestTenantFieldSemantics(t *testing.T) {
	cases := []struct {
		name       string
		args       map[string]any
		owner      string
		wantCode   ErrorCode
		wantCalls  int
		wantStored int
	}{
		{
			name: "missing tenant argument", args: map[string]any{"tenant_id": "t_acme", "order_id": "ord_dual"},
			owner: "t_acme", wantCode: CodeOwnershipDenied,
		},
		{
			name: "non-string tenant argument", args: map[string]any{"tenant_id": "t_acme", "review_tenant": json.Number("1"), "order_id": "ord_dual"},
			owner: "t_acme", wantCode: CodeOwnershipDenied,
		},
		{
			name: "tenant conflicts with policy decision", args: map[string]any{"tenant_id": "t_acme", "review_tenant": "t_other", "order_id": "ord_dual"},
			owner: "t_acme", wantCode: CodeOwnershipDenied,
		},
		{
			name: "matching tenant still requires provider owner match", args: map[string]any{"tenant_id": "t_acme", "review_tenant": "t_acme", "order_id": "ord_dual"},
			owner: "t_other", wantCode: CodeOwnershipDenied, wantCalls: 1,
		},
		{
			name: "matching tenant and authoritative owner", args: map[string]any{"tenant_id": "t_acme", "review_tenant": "t_acme", "order_id": "ord_dual"},
			owner: "t_acme", wantCalls: 1, wantStored: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyExecutor{}
			provider := &trackingOwnership{owner: tc.owner}
			svc, _, approvals := integrationServiceWithOwnership(t, spy, 100, nil, provider)
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: testPrincipal(t, "support_bot"),
				ToolName:  "test.dual",
				Arguments: tc.args,
			})
			if tc.wantCode == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, tc.wantCode)
			}
			if provider.Calls() != tc.wantCalls {
				t.Fatalf("ownership calls = %d, want %d", provider.Calls(), tc.wantCalls)
			}
			stored, listErr := approvals.ListSummaries()
			if listErr != nil {
				t.Fatal(listErr)
			}
			if got := len(stored); got != tc.wantStored {
				t.Fatalf("stored approvals = %d, want %d", got, tc.wantStored)
			}
			if spy.Calls() != 0 {
				t.Fatalf("executor calls = %d, want 0", spy.Calls())
			}
		})
	}
}

func TestOwnershipVerificationBeforeExecution(t *testing.T) {
	cases := []struct {
		name        string
		owner       string
		providerErr error
		wantCode    ErrorCode
		wantEvents  []audit.EventType
		wantCalls   int
	}{
		{
			name: "matching owner", owner: "t_acme",
			wantEvents: []audit.EventType{audit.EventPolicyAllowed, audit.EventOwnershipAllowed, audit.EventExecutionStarted, audit.EventExecutionSucceeded},
			wantCalls:  1,
		},
		{
			name: "different owner", owner: "t_other", wantCode: CodeOwnershipDenied,
			wantEvents: []audit.EventType{audit.EventPolicyAllowed, audit.EventOwnershipDenied},
		},
		{
			name: "resource not found", wantCode: CodeOwnershipDenied,
			wantEvents: []audit.EventType{audit.EventPolicyAllowed, audit.EventOwnershipDenied},
		},
		{
			name: "provider unavailable", providerErr: ownership.ErrUnavailable, wantCode: CodeOwnershipUnavailable,
			wantEvents: []audit.EventType{audit.EventPolicyAllowed, audit.EventOwnershipUnavailable},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &trackingOwnership{owner: tc.owner, err: tc.providerErr}
			svc, ledger, _, spy := exampleGovernance(t, provider, 100)
			_, err := svc.Execute(context.Background(), ExecuteRequest{
				Principal: testPrincipal(t, "reader_bot"),
				ToolName:  "orders.lookup",
				Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1042"},
			})
			if tc.wantCode == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, tc.wantCode)
			}
			if spy.Calls() != tc.wantCalls {
				t.Fatalf("executor calls = %d, want %d", spy.Calls(), tc.wantCalls)
			}
			assertEventTypes(t, ledger, tc.wantEvents...)
			if provider.Calls() != 1 {
				t.Fatalf("ownership calls = %d, want 1", provider.Calls())
			}
		})
	}
}

func TestExplicitNoResourceSkipsOwnership(t *testing.T) {
	spy := &spyExecutor{}
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, _ := integrationServiceWithOwnership(t, spy, 100, nil, provider)
	if _, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "test.read",
		Arguments: map[string]any{"tenant_id": "t_acme"},
	}); err != nil {
		t.Fatal(err)
	}
	if provider.Calls() != 0 {
		t.Fatalf("ownership calls = %d, want 0 for explicit no-resource tool", provider.Calls())
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyAllowed, audit.EventExecutionStarted, audit.EventExecutionSucceeded)
}

func TestPolicyDenySkipsOwnershipLookup(t *testing.T) {
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, _, spy := exampleGovernance(t, provider, 100)
	_, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "reader_bot"),
		ToolName:  "orders.lookup",
		Arguments: map[string]any{"tenant_id": "t_other", "order_id": "ord_1042"},
	})
	requireCode(t, err, CodePolicyDenied)
	if provider.Calls() != 0 {
		t.Fatalf("ownership calls = %d, want 0", provider.Calls())
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyDenied)
}

type funcOwnership func(ctx context.Context, ref ownership.ResourceRef) (string, error)

func (f funcOwnership) Owner(ctx context.Context, ref ownership.ResourceRef) (string, error) {
	return f(ctx, ref)
}

func TestOwnershipIndeterminateResultsFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		provider func(context.CancelFunc) ownership.Provider
	}{
		{
			name: "empty owner with nil error",
			provider: func(context.CancelFunc) ownership.Provider {
				return funcOwnership(func(context.Context, ownership.ResourceRef) (string, error) { return "", nil })
			},
		},
		{
			name: "ordinary provider error",
			provider: func(context.CancelFunc) ownership.Provider {
				return funcOwnership(func(context.Context, ownership.ResourceRef) (string, error) {
					return "", errors.New("backend failed")
				})
			},
		},
		{
			name: "provider returns context cancellation",
			provider: func(context.CancelFunc) ownership.Provider {
				return funcOwnership(func(context.Context, ownership.ResourceRef) (string, error) {
					return "", context.Canceled
				})
			},
		},
		{
			name: "context canceled immediately after provider success",
			provider: func(cancel context.CancelFunc) ownership.Provider {
				return funcOwnership(func(context.Context, ownership.ResourceRef) (string, error) {
					cancel()
					return "t_acme", nil
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			svc, ledger, approvals, spy := exampleGovernance(t, tc.provider(cancel), 100)
			_, err := svc.Execute(ctx, ExecuteRequest{
				Principal: testPrincipal(t, "support_bot"),
				ToolName:  "payments.refund",
				Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"},
			})
			requireCode(t, err, CodeOwnershipUnavailable)
			stored, listErr := approvals.ListSummaries()
			if listErr != nil {
				t.Fatal(listErr)
			}
			if got := len(stored); got != 0 {
				t.Fatalf("approvals created = %d, want 0", got)
			}
			if spy.Calls() != 0 {
				t.Fatalf("executor calls = %d, want 0", spy.Calls())
			}
			assertEventTypes(t, ledger, audit.EventPolicyApprovalRequired, audit.EventOwnershipUnavailable)
		})
	}
}

func TestOwnershipDenialCreatesNoApproval(t *testing.T) {
	provider := &trackingOwnership{owner: "t_other"}
	svc, ledger, approvals, spy := exampleGovernance(t, provider, 100)
	_, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "support_bot"),
		ToolName:  "payments.refund",
		Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"},
	})
	requireCode(t, err, CodeOwnershipDenied)
	stored, listErr := approvals.ListSummaries()
	if listErr != nil {
		t.Fatal(listErr)
	}
	if got := len(stored); got != 0 {
		t.Fatalf("approvals created = %d, want 0", got)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyApprovalRequired, audit.EventOwnershipDenied)
}

func TestApprovedActionRevalidatesOwnershipBeforeConsumption(t *testing.T) {
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, approvals, spy := exampleGovernance(t, provider, 100)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)

	provider.SetOwner("t_other")
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeOwnershipDenied)
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Approved {
		t.Fatalf("approval status = %s, want APPROVED", stored.Status)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventOwnershipAllowed, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired, audit.EventOwnershipDenied)

	provider.SetOwner("t_acme")
	if _, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: args, ApprovalID: pending.Approval.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventOwnershipAllowed, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired, audit.EventOwnershipDenied,
		audit.EventPolicyApprovalRequired, audit.EventOwnershipAllowed, audit.EventApprovalConsumed,
		audit.EventExecutionStarted, audit.EventExecutionSucceeded)
}

func TestApprovedActionOwnershipProviderFailureDoesNotConsume(t *testing.T) {
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, approvals, spy := exampleGovernance(t, provider, 100)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	provider.SetError(ownership.ErrUnavailable)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeOwnershipUnavailable)
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Approved {
		t.Fatalf("approval status = %s, want APPROVED", stored.Status)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventOwnershipAllowed, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired, audit.EventOwnershipUnavailable)
}
func TestOwnershipAuditFailureOnApprovedActionPreventsConsumption(t *testing.T) {
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, approvals, spy := exampleGovernance(t, provider, 5)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	approve(t, approvals, pending.Approval.ID)
	_, err = svc.Execute(context.Background(), ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: args, ApprovalID: pending.Approval.ID,
	})
	requireCode(t, err, CodeAuditUnavailable)
	stored, err := approvals.Get(pending.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != approval.Approved {
		t.Fatalf("approval status = %s, want APPROVED", stored.Status)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger,
		audit.EventPolicyApprovalRequired, audit.EventOwnershipAllowed, audit.EventApprovalRequested,
		audit.EventApprovalApproved, audit.EventPolicyApprovalRequired)
}
func TestOwnershipAuditFailurePreventsApprovalCreation(t *testing.T) {
	provider := &trackingOwnership{owner: "t_acme"}
	svc, ledger, approvals, spy := exampleGovernance(t, provider, 1)
	_, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "support_bot"),
		ToolName:  "payments.refund",
		Arguments: map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"},
	})
	requireCode(t, err, CodeAuditUnavailable)
	stored, listErr := approvals.ListSummaries()
	if listErr != nil {
		t.Fatal(listErr)
	}
	if got := len(stored); got != 0 {
		t.Fatalf("approvals created = %d, want 0", got)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d, want 0", spy.Calls())
	}
	assertEventTypes(t, ledger, audit.EventPolicyApprovalRequired)
}
