package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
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
		 "review_fields":[],"audit_fields":[],
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{"tenant_id":{"type":"string"}},"required":["tenant_id"]}},
		{"name":"test.write","version":1,"risk":"write","executor":"test.spy",
		 "review_fields":[],"audit_fields":[],
		 "args_schema":{"type":"object","additionalProperties":false,
			"properties":{
				"tenant_id":{"type":"string"},
				"value":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]},
				"list":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}},"required":["n"]}}
			},"required":["tenant_id"]}}
	]}`
	reg, err := registry.Parse([]byte(tools))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func integrationService(t *testing.T, exec executor.Executor, ledgerCapacity int, clock *deterministicClock) (*Service, *audit.Ledger, *approval.Manager) {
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
	return testService(t, reg, pol, execs, ledger, approvals), ledger, approvals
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
	created, err := approvals.Create(approval.Request{
		Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired},
		Action:   action,
		TTL:      ttl,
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
		"review_fields":["reason"],"audit_fields":[],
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

func TestCallerArgumentMutationAfterEntryCannotChangeEvaluatedApprovedOrDispatchedAction(t *testing.T) {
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
	svc := testService(t, reg, pol, execs, ledger, approvals)
	principal := testPrincipal(t, "support_bot")
	args := map[string]any{
		"tenant_id": "t_acme",
		"value":     map[string]any{"n": json.Number("1")},
		"list":      []any{map[string]any{"n": json.Number("2")}},
	}
	pending, err := svc.Execute(context.Background(), ExecuteRequest{Principal: principal, ToolName: "test.write", Arguments: args})
	if err != nil {
		t.Fatal(err)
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
			Principal: principal, ToolName: "test.write", Arguments: args, ApprovalID: pending.Approval.ID,
		})
		done <- outcome{result: result, err: err}
	}()

	select {
	case <-clock.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("execution did not reach the blocked audit append")
	}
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
	if got := dispatched["value"].(map[string]any)["n"]; got != json.Number("1") {
		t.Fatalf("dispatched nested value = %v, want 1", got)
	}
	if got := dispatched["list"].([]any)[0].(map[string]any)["n"]; got != json.Number("2") {
		t.Fatalf("dispatched array value = %v, want 2", got)
	}
}

var _ = fmt.Sprintf
var _ = errors.Is
