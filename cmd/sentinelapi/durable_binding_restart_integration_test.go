package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/agents"
	"github.com/MuhammadBilal561/sentinelapi/internal/api"
	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

func durableRegistryDocument(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(), "examples", "config", "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func durableRegistryFromDocument(t *testing.T, doc map[string]any) *registry.Registry {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func durableRegistryWithResource(t *testing.T, mutate func(map[string]any)) *registry.Registry {
	t.Helper()
	doc := durableRegistryDocument(t)
	for _, raw := range doc["tools"].([]any) {
		tool := raw.(map[string]any)
		if tool["name"] == "payments.refund" {
			mutate(tool["resource"].(map[string]any))
			return durableRegistryFromDocument(t, doc)
		}
	}
	t.Fatal("payments.refund not found")
	return nil
}

func durablePolicy(t *testing.T, reg *registry.Registry, mappings map[string]string, grants map[string][]string) *policy.Engine {
	t.Helper()
	mappingList := make([]any, 0, len(mappings))
	for tool, field := range mappings {
		mappingList = append(mappingList, map[string]any{"tool_name": tool, "field": field})
	}
	agentList := make([]any, 0, len(grants))
	for agent, tenants := range grants {
		agentList = append(agentList, map[string]any{"agent_id": agent, "allowed_tenants": tenants})
	}
	data, err := json.Marshal(map[string]any{
		"policy_version":     1,
		"tool_tenant_fields": mappingList,
		"agents":             agentList,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Parse(data, reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func durableGovernance(t *testing.T, reg *registry.Registry, pol *policy.Engine, own ownership.Provider, mgr *approval.Manager, ledger *audit.Ledger, execs *executor.Registry) *governance.Service {
	t.Helper()
	svc, err := governance.New(governance.Config{
		Registry: reg, Policy: pol, Approvals: mgr, Executors: execs, Ownership: own, Audit: ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func durableExecutors(t *testing.T, spy executor.Executor) *executor.Registry {
	t.Helper()
	execs, err := executor.NewRegistry(
		executor.Registration{ID: executor.MockOrdersID, Executor: spy},
		executor.Registration{ID: executor.MockPaymentsID, Executor: spy},
		executor.Registration{ID: executor.MockAccountsID, Executor: spy},
	)
	if err != nil {
		t.Fatal(err)
	}
	return execs
}

func durableArgs() map[string]any {
	return map[string]any{
		"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "t_acme",
	}
}

func durableCreateApproval(t *testing.T, svc *governance.Service, principal authn.Principal) string {
	t.Helper()
	result, err := svc.Execute(context.Background(), governance.ExecuteRequest{
		Principal: principal, ToolName: "payments.refund", Arguments: durableArgs(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Approval == nil {
		t.Fatal("approval missing")
	}
	return result.Approval.ID
}

func requireGovernanceCode(t *testing.T, err error, want governance.ErrorCode) {
	t.Helper()
	code, ok := governance.CodeOf(err)
	if !ok || code != want {
		t.Fatalf("error = %v, want %s", err, want)
	}
}

func consumedEventsFor(t *testing.T, admin *sql.DB, id string) int {
	t.Helper()
	var count int
	if err := admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.consumed' AND approval_id = $1`, id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestDurableBindingRestartUnchangedConfiguration(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)

	mgr1, ledger1, store1 := h.open(t, clock)
	svc1 := durableGovernance(t, reg, pol, own, mgr1, ledger1, execs)
	id := durableCreateApproval(t, svc1, h.principal)
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr1.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	reg2 := durableRegistryWithResource(t, func(map[string]any) {})
	pol2 := durablePolicy(t, reg2, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	mgr2, ledger2, store2 := h.open(t, clock)
	defer store2.Close()
	svc2 := durableGovernance(t, reg2, pol2, own, mgr2, ledger2, execs)
	if _, err := svc2.Execute(context.Background(), governance.ExecuteRequest{
		Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
	}); err != nil {
		t.Fatal(err)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	stored, err := mgr2.Get(id)
	if err != nil || stored.Status != approval.Consumed {
		t.Fatalf("status = %s, %v", stored.Status, err)
	}
	if got := consumedEventsFor(t, h.admin, id); got != 1 {
		t.Fatalf("consumed events = %d, want 1", got)
	}
}

func TestDurableBindingRestartChangedConfiguration(t *testing.T) {
	h := newDurableHarness(t)
	clock := newDurableClock()
	cases := []struct {
		name      string
		mutateReg func(map[string]any)
		field     string
		grants    []string
		want      governance.ErrorCode
	}{
		{"resource id field", func(r map[string]any) { r["id_field"] = "reason" }, "tenant_id", []string{"t_acme"}, governance.CodeApprovalMismatch},
		{"resource tenant field", func(r map[string]any) { r["tenant_field"] = "reason" }, "tenant_id", []string{"t_acme"}, governance.CodeApprovalMismatch},
		{"resource mode", func(r map[string]any) {
			r["mode"] = "none"
			delete(r, "type")
			delete(r, "id_field")
			delete(r, "tenant_field")
		}, "tenant_id", []string{"t_acme"}, governance.CodeApprovalMismatch},
		{"resource type", func(r map[string]any) { r["type"] = "account" }, "tenant_id", []string{"t_acme"}, governance.CodeApprovalMismatch},
		{"policy tenant field", func(map[string]any) {}, "reason", []string{"t_acme"}, governance.CodeApprovalMismatch},
		{"policy grant removed", func(map[string]any) {}, "tenant_id", []string{"t_other"}, governance.CodePolicyDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.reset(t)
			reg := durableRegistryWithResource(t, func(map[string]any) {})
			pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
			own := &mutableOwnership{owner: "t_acme"}
			spy := &countingExecutor{}
			execs := durableExecutors(t, spy)
			mgr1, ledger1, store1 := h.open(t, clock)
			svc1 := durableGovernance(t, reg, pol, own, mgr1, ledger1, execs)
			id := durableCreateApproval(t, svc1, h.principal)
			reviewer, _ := approval.NewReviewer("reviewer_1")
			if _, err := mgr1.Approve(id, reviewer); err != nil {
				t.Fatal(err)
			}
			if err := store1.Close(); err != nil {
				t.Fatal(err)
			}

			reg2 := durableRegistryWithResource(t, tc.mutateReg)
			pol2 := durablePolicy(t, reg2, map[string]string{"payments.refund": tc.field}, map[string][]string{"support_bot": tc.grants})
			mgr2, ledger2, store2 := h.open(t, clock)
			defer store2.Close()
			svc2 := durableGovernance(t, reg2, pol2, own, mgr2, ledger2, execs)
			_, err := svc2.Execute(context.Background(), governance.ExecuteRequest{
				Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
			})
			requireGovernanceCode(t, err, tc.want)
			stored, getErr := mgr2.Get(id)
			if getErr != nil || stored.Status != approval.Approved {
				t.Fatalf("status = %s, %v", stored.Status, getErr)
			}
			if spy.Calls() != 0 {
				t.Fatalf("executor calls = %d, want 0", spy.Calls())
			}
			if got := consumedEventsFor(t, h.admin, id); got != 0 {
				t.Fatalf("consumed events = %d, want 0", got)
			}
		})
	}
}

func TestDurableMultiInstanceConfigurationDivergence(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	baseReg := durableRegistryWithResource(t, func(map[string]any) {})
	basePolicy := durablePolicy(t, baseReg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	m1, l1, s1 := h.open(t, clock)
	defer s1.Close()
	m2, l2, s2 := h.open(t, clock)
	defer s2.Close()
	svcA := durableGovernance(t, baseReg, basePolicy, own, m1, l1, execs)
	id := durableCreateApproval(t, svcA, h.principal)
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := m1.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	changedReg := durableRegistryWithResource(t, func(r map[string]any) { r["id_field"] = "reason" })
	svcB := durableGovernance(t, changedReg, basePolicy, own, m2, l2, execs)
	_, err := svcB.Execute(context.Background(), governance.ExecuteRequest{
		Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
	})
	requireGovernanceCode(t, err, governance.CodeApprovalMismatch)
	if stored, _ := m1.Get(id); stored.Status != approval.Approved {
		t.Fatalf("status after divergence = %s", stored.Status)
	}
	if _, err := svcA.Execute(context.Background(), governance.ExecuteRequest{
		Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
	}); err != nil {
		t.Fatal(err)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, id); got != 1 {
		t.Fatalf("consumed events = %d, want 1", got)
	}
}

func TestDurableConcurrentBoundGovernanceConsumers(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	m1, l1, s1 := h.open(t, clock)
	defer s1.Close()
	m2, l2, s2 := h.open(t, clock)
	defer s2.Close()
	svc1 := durableGovernance(t, reg, pol, own, m1, l1, execs)
	svc2 := durableGovernance(t, reg, pol, own, m2, l2, execs)
	id := durableCreateApproval(t, svc1, h.principal)
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := m1.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, svc := range []*governance.Service{svc1, svc2} {
		go func(svc *governance.Service) {
			<-start
			_, err := svc.Execute(context.Background(), governance.ExecuteRequest{
				Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
			})
			results <- err
		}(svc)
	}
	close(start)
	success := 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			success++
			continue
		}
		code, ok := governance.CodeOf(err)
		if !ok || code != governance.CodeApprovalConsumed {
			t.Fatalf("concurrent consume error = %v", err)
		}
	}
	if success != 1 {
		t.Fatalf("successful consumers = %d, want 1", success)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, id); got != 1 {
		t.Fatalf("consumed events = %d, want 1", got)
	}
}

func TestDurableOwnershipRevalidation(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	_, ownershipDSN, _, _ := postgresIntegrationDSNs(t)
	_ = ensureRuntimeRole(t, h.admin, ownershipDSN)
	provider := openPostgresOwnership(t, ownershipDSN)
	defer provider.Close()
	const resourceID = "ord_bind_e2e"
	putOwnership(t, h.admin, "order", resourceID, "t_acme")
	defer deleteOwnership(t, h.admin, "order", resourceID)
	clock := newDurableClock()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	mgr, ledger, store := h.open(t, clock)
	defer store.Close()
	svc := durableGovernance(t, reg, pol, provider, mgr, ledger, execs)
	args := durableArgs()
	args["order_id"] = resourceID
	result, err := svc.Execute(context.Background(), governance.ExecuteRequest{Principal: h.principal, ToolName: "payments.refund", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	id := result.Approval.ID
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	moveOwnership(t, h.admin, "order", resourceID, "t_other")
	_, err = svc.Execute(context.Background(), governance.ExecuteRequest{Principal: h.principal, ToolName: "payments.refund", Arguments: args, ApprovalID: id})
	requireGovernanceCode(t, err, governance.CodeOwnershipDenied)
	stored, _ := mgr.Get(id)
	if stored.Status != approval.Approved {
		t.Fatalf("status = %s", stored.Status)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, id); got != 0 {
		t.Fatalf("consumed events = %d", got)
	}
}

func TestDurableLegacyNullApprovalRejectedByGovernance(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	mgr, ledger, store := h.open(t, clock)
	defer store.Close()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	svc := durableGovernance(t, reg, pol, own, mgr, ledger, execs)
	action := approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}
	fingerprint, _ := approval.ComputeFingerprint(action)
	legacy := approval.Approval{
		ID: fmt.Sprintf("apr_%016x", time.Now().UnixNano()), Status: approval.Pending,
		AgentID: h.principal.AgentID(), ToolName: h.tool.Name, ToolVersion: h.tool.Version,
		ToolRisk: h.tool.Risk, ToolExecutor: h.tool.Executor, Fingerprint: fingerprint,
		ReviewData: map[string]any{"order_id": "ord_1"}, CreatedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Minute),
	}
	if _, err := store.Create(context.Background(), legacy, approval.EventFor(legacy, audit.EventApprovalRequested, "")); err != nil {
		t.Fatal(err)
	}
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr.Approve(legacy.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Execute(context.Background(), governance.ExecuteRequest{Principal: h.principal, ToolName: "payments.refund", Arguments: h.args(), ApprovalID: legacy.ID})
	requireGovernanceCode(t, err, governance.CodeApprovalMismatch)
	stored, _ := mgr.Get(legacy.ID)
	if stored.Status != approval.Approved {
		t.Fatalf("status = %s", stored.Status)
	}
	if spy.Calls() != 0 {
		t.Fatalf("executor calls = %d", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, legacy.ID); got != 0 {
		t.Fatalf("consumed events = %d", got)
	}
}

func TestDurableSecondConsumptionAfterRestart(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	mgr1, ledger1, store1 := h.open(t, clock)
	svc1 := durableGovernance(t, reg, pol, own, mgr1, ledger1, execs)
	id := durableCreateApproval(t, svc1, h.principal)
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr1.Approve(id, reviewer); err != nil {
		t.Fatal(err)
	}
	if _, err := svc1.Execute(context.Background(), governance.ExecuteRequest{Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id}); err != nil {
		t.Fatal(err)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d", spy.Calls())
	}
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	mgr2, ledger2, store2 := h.open(t, clock)
	defer store2.Close()
	svc2 := durableGovernance(t, reg, pol, own, mgr2, ledger2, execs)
	_, err := svc2.Execute(context.Background(), governance.ExecuteRequest{Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id})
	requireGovernanceCode(t, err, governance.CodeApprovalConsumed)
	if spy.Calls() != 1 {
		t.Fatalf("executor calls after restart = %d", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, id); got != 1 {
		t.Fatalf("consumed events = %d", got)
	}
}

func TestDurableReviewerHTTPApprovalThenExecution(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	reg := durableRegistryWithResource(t, func(map[string]any) {})
	pol := durablePolicy(t, reg, map[string]string{"payments.refund": "tenant_id"}, map[string][]string{"support_bot": {"t_acme"}})
	own := &mutableOwnership{owner: "t_acme"}
	spy := &countingExecutor{}
	execs := durableExecutors(t, spy)
	mgr, ledger, store := h.open(t, clock)
	svc := durableGovernance(t, reg, pol, own, mgr, ledger, execs)
	agentDir, err := agents.Load(validAgentsPath(t), reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	reviewerDir, err := reviewers.Load(validReviewersPath(t), agentDir.HasAgent, reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	handler := api.NewHandler(api.Options{
		Registry: reg, Authenticator: agentDir.Authenticator(), Authorizer: agentDir.Authorizer(),
		Governor: svc, Reviewers: reviewerDir, Approvals: mgr,
	})
	server := httptest.NewServer(handler)
	addr := strings.TrimPrefix(server.URL, "http://")
	client := newTestClient(t)
	id := durableCreateApproval(t, svc, h.principal)
	status, body, _ := do(t, client, addr, http.MethodPost, "/v1/approvals/"+id+"/approve", testReviewerToken(), "")
	if status != http.StatusOK {
		server.Close()
		store.Close()
		t.Fatalf("reviewer approve: %d %s", status, body)
	}
	stored, err := mgr.Get(id)
	if err != nil || stored.Status != approval.Approved {
		server.Close()
		store.Close()
		t.Fatalf("status = %s, %v", stored.Status, err)
	}
	server.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	mgr2, ledger2, store2 := h.open(t, clock)
	defer store2.Close()
	svc2 := durableGovernance(t, reg, pol, own, mgr2, ledger2, execs)
	if _, err := svc2.Execute(context.Background(), governance.ExecuteRequest{
		Principal: h.principal, ToolName: "payments.refund", Arguments: durableArgs(), ApprovalID: id,
	}); err != nil {
		t.Fatal(err)
	}
	if spy.Calls() != 1 {
		t.Fatalf("executor calls = %d, want 1", spy.Calls())
	}
	if got := consumedEventsFor(t, h.admin, id); got != 1 {
		t.Fatalf("consumed events = %d, want 1", got)
	}
}
