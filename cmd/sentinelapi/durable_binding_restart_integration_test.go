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
	"slices"
	"sort"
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
	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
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
	listStatus, listBody, _ := do(t, client, addr, http.MethodGet,
		"/v1/approvals?agent_id=support_bot&tool_name=payments.refund&status=PENDING&limit=1", testReviewerToken(), "")
	if listStatus != http.StatusOK || !strings.Contains(listBody, id) {
		server.Close()
		store.Close()
		t.Fatalf("reviewer list: %d %s", listStatus, listBody)
	}
	for _, forbidden := range []string{`"review"`, `"arguments"`, `"fingerprint"`, `"executor"`} {
		if strings.Contains(listBody, forbidden) {
			server.Close()
			store.Close()
			t.Fatalf("reviewer list exposed %s: %s", forbidden, listBody)
		}
	}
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

func TestDurableReadinessReflectsPostgresAvailability(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	_, _, store := h.open(t, clock)
	health := api.NewHealth(nil)
	health.AddCheck("approval_audit_postgres", store.PingContext)
	health.SetReady(true)
	handler := api.NewHandler(api.Options{Health: health})
	if rec := doHandler(handler, "/readyz"); rec.Code != 200 {
		t.Fatalf("ready status = %d", rec.Code)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := doHandler(handler, "/readyz"); rec.Code != 503 {
		t.Fatalf("closed pool status = %d, want 503", rec.Code)
	}
}

func doHandler(handler http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestDurableBoundedApprovalListing(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	mgr, _, store := h.open(t, clock)
	defer store.Close()
	reviewer, _ := approval.NewReviewer("reviewer_1")
	ids := make([]string, 0, 6)
	approvedID := ""
	for i := 0; i < 6; i++ {
		created, err := mgr.Create(h.request(0))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, created.ID)
		if i == 1 {
			if _, err := mgr.Approve(created.ID, reviewer); err != nil {
				t.Fatal(err)
			}
			approvedID = created.ID
		}
		if i == 2 {
			if _, err := mgr.Reject(created.ID, reviewer); err != nil {
				t.Fatal(err)
			}
		}
	}
	sort.Strings(ids)
	scope := approval.ListOptions{AgentScope: []string{testSupportAgent}, ToolScope: []string{"payments.refund"}, Limit: 2}
	page1, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(durableListingIDs(page1), ids[:2]) || page1.NextCursor != ids[1] {
		t.Fatalf("page1 = %v, next %s", durableListingIDs(page1), page1.NextCursor)
	}
	scope.Cursor = page1.NextCursor
	page2, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(durableListingIDs(page2), ids[2:4]) || page2.NextCursor != ids[3] {
		t.Fatalf("page2 = %v, next %s", durableListingIDs(page2), page2.NextCursor)
	}
	scope.Cursor = page2.NextCursor
	page3, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(durableListingIDs(page3), ids[4:]) || page3.NextCursor != "" {
		t.Fatalf("page3 = %v, next %s", durableListingIDs(page3), page3.NextCursor)
	}
	scope.Cursor = "apr_0000000000000000"
	beforeAll, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil || !slices.Equal(durableListingIDs(beforeAll), ids[:2]) {
		t.Fatalf("cursor before all = %v, %v", durableListingIDs(beforeAll), err)
	}
	scope.Cursor = ids[len(ids)-1]
	afterAll, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil || len(afterAll.Approvals) != 0 {
		t.Fatalf("cursor after all = %v, %v", durableListingIDs(afterAll), err)
	}
	scope.Cursor = ""
	scope.Status = approval.Approved
	filtered, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil || len(filtered.Approvals) != 1 || filtered.Approvals[0].ID != approvedID {
		t.Fatalf("approved = %v, %v", durableListingIDs(filtered), err)
	}
	scope.Status = ""
	scope.AgentID = "reader_bot"
	expanded, err := mgr.ListPageContext(context.Background(), scope)
	if err != nil || len(expanded.Approvals) != 0 {
		t.Fatalf("filter widened scope: %v, %v", durableListingIDs(expanded), err)
	}
	if page, err := mgr.ListPageContext(context.Background(), approval.ListOptions{}); err != nil || len(page.Approvals) != 0 {
		t.Fatalf("empty scope = %v, %v", durableListingIDs(page), err)
	}

	var raw []byte
	if err := h.admin.QueryRowContext(context.Background(), `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+persistence.ApprovalListPageSQL,
		[]string{testSupportAgent}, []string{"payments.refund"}, nil, nil, nil, nil, 3).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plan []struct{ Plan map[string]any }
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	if plan[0].Plan["Node Type"] != "Limit" {
		t.Fatalf("top plan node = %v", plan[0].Plan["Node Type"])
	}
	if rows, _ := plan[0].Plan["Actual Rows"].(float64); rows > 4 {
		t.Fatalf("EXPLAIN returned %v rows, want at most 4", rows)
	}
}

func durableListingIDs(page approval.ListPage) []string {
	out := make([]string, len(page.Approvals))
	for i, a := range page.Approvals {
		out[i] = a.ID
	}
	return out
}

func TestDurableApprovalListingLargePlan(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	adminExec(t, h.admin, "seed large approval fixture", `
		INSERT INTO public.approval_records
		(id,status,agent_id,tool_name,tool_version,tool_risk,tool_executor,fingerprint,review_data,created_at,expires_at,reviewer_id,consumed_at)
		SELECT s.id, s.status, s.agent_id, s.tool_name, 1, 'read', 'mock.orders',
		       'sha256:'||repeat('0',64), NULL, s.created_at, s.created_at + interval '1 day',
		       CASE WHEN s.status IN ('APPROVED','REJECTED','CONSUMED') THEN 'reviewer_1' ELSE '' END,
		       CASE WHEN s.status = 'CONSUMED' THEN s.created_at + interval '1 minute' ELSE NULL END
		FROM (
			SELECT 'apr_'||lpad(to_hex(g),16,'0') AS id,
			       CASE g % 5 WHEN 0 THEN 'PENDING' WHEN 1 THEN 'APPROVED' WHEN 2 THEN 'REJECTED' WHEN 3 THEN 'EXPIRED' ELSE 'CONSUMED' END AS status,
			       CASE g % 4 WHEN 0 THEN 'support_bot' WHEN 1 THEN 'reader_bot' WHEN 2 THEN 'admin_bot' ELSE 'tester_bot' END AS agent_id,
			       CASE g % 3 WHEN 0 THEN 'payments.refund' WHEN 1 THEN 'orders.lookup' ELSE 'accounts.close' END AS tool_name,
			       now() - (g || ' seconds')::interval AS created_at
			FROM generate_series(1,100000) g
		) s`)
	adminExec(t, h.admin, "analyze large approval fixture", `ANALYZE public.approval_records`)
	approvalIndexes := approvalIndexNames(t, h.admin)

	adminConn, err := h.admin.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer adminConn.Close()
	if _, err := adminConn.ExecContext(context.Background(), `SET max_parallel_workers_per_gather = 0`); err != nil {
		t.Fatal(err)
	}

	const pageLimit = 20
	budget := explainBudget{
		MaxScanWork: 25000, MaxNodeScanWork: 25000, MaxSortInputRows: 5000,
		MaxSortTempBlocks: 1000, MaxSortSpaceKB: 10240, MaxBuffers: 5000,
	}
	variants := []struct {
		name   string
		cursor string
		status string
	}{
		{name: "first"},
		{name: "before", cursor: "apr_0000000000000000"},
		{name: "middle", cursor: "apr_000000000000c350"},
		{name: "near end", cursor: "apr_0000000000018696"},
		{name: "after end", cursor: "apr_ffffffffffffffff"},
		{name: "status middle", cursor: "apr_000000000000c350", status: string(approval.Approved)},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			var cursor any
			if variant.cursor != "" {
				cursor = variant.cursor
			}
			var status any
			if variant.status != "" {
				status = variant.status
			}
			var raw []byte
			if err := adminConn.QueryRowContext(context.Background(),
				`EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+persistence.ApprovalListPageSQL,
				[]string{testSupportAgent}, []string{"payments.refund"}, status, nil, nil, cursor, pageLimit+1).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var explained []explainResult
			if err := json.Unmarshal(raw, &explained); err != nil {
				t.Fatal(err)
			}
			result := explained[0]
			if result.Plan.NodeType != "Limit" {
				t.Fatalf("top node = %q, want Limit", result.Plan.NodeType)
			}
			if result.Plan.ActualRows > pageLimit+1 {
				t.Fatalf("top Limit actual rows = %v, want at most %d", result.Plan.ActualRows, pageLimit+1)
			}
			analysis := checkExplain(t, result.Plan, approvalIndexes, budget)
			t.Logf("variant=%s limit_rows=%v scan_work=%v buffers=%v execution_ms=%v",
				variant.name, result.Plan.ActualRows, analysis.ScanWork, analysis.Buffers, result.ExecutionTime)
		})
	}
}

func approvalIndexNames(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'approval_records'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

type explainResult struct {
	Plan          explainNode `json:"Plan"`
	ExecutionTime float64     `json:"Execution Time"`
}

type explainNode struct {
	NodeType           string        `json:"Node Type"`
	RelationName       string        `json:"Relation Name"`
	IndexName          string        `json:"Index Name"`
	ActualRows         float64       `json:"Actual Rows"`
	ActualLoops        float64       `json:"Actual Loops"`
	RowsRemovedFilter  float64       `json:"Rows Removed by Filter"`
	RowsRemovedRecheck float64       `json:"Rows Removed by Index Recheck"`
	SortMethod         string        `json:"Sort Method"`
	SortSpaceType      string        `json:"Sort Space Type"`
	SortSpaceUsed      float64       `json:"Sort Space Used"`
	TempReadBlocks     float64       `json:"Temp Read Blocks"`
	TempWrittenBlocks  float64       `json:"Temp Written Blocks"`
	SharedHit          float64       `json:"Shared Hit Blocks"`
	SharedRead         float64       `json:"Shared Read Blocks"`
	Plans              []explainNode `json:"Plans"`
}

type explainBudget struct {
	MaxScanWork       float64
	MaxNodeScanWork   float64
	MaxSortInputRows  float64
	MaxSortTempBlocks float64
	MaxSortSpaceKB    float64
	MaxBuffers        float64
}

type explainAnalysis struct {
	ScanWork    float64
	Buffers     float64
	Diagnostics []string
	Violations  []string
}

func analyzeExplain(root explainNode, approvalIndexes map[string]bool, budget explainBudget) explainAnalysis {
	var analysis explainAnalysis
	analysis.Buffers = root.SharedHit + root.SharedRead
	if analysis.Buffers > budget.MaxBuffers {
		analysis.Violations = append(analysis.Violations, fmt.Sprintf("root shared buffers %v exceed %v", analysis.Buffers, budget.MaxBuffers))
	}
	var walk func(explainNode)
	walk = func(node explainNode) {
		loops := node.ActualLoops
		if loops < 1 {
			loops = 1
		}
		if isApprovalScan(node, approvalIndexes) {
			work := (node.ActualRows + node.RowsRemovedFilter + node.RowsRemovedRecheck) * loops
			analysis.ScanWork += work
			analysis.Diagnostics = append(analysis.Diagnostics,
				fmt.Sprintf("approval scan node=%s index=%s rows=%v loops=%v removed_filter=%v removed_recheck=%v work=%v",
					node.NodeType, node.IndexName, node.ActualRows, loops, node.RowsRemovedFilter, node.RowsRemovedRecheck, work))
			if work > budget.MaxNodeScanWork {
				analysis.Violations = append(analysis.Violations, fmt.Sprintf("scan node %s processed %v rows, want at most %v", node.NodeType, work, budget.MaxNodeScanWork))
			}
		}
		if node.NodeType == "Sort" {
			inputRows := 0.0
			if len(node.Plans) > 0 {
				child := node.Plans[0]
				childLoops := child.ActualLoops
				if childLoops < 1 {
					childLoops = 1
				}
				inputRows = child.ActualRows * childLoops
			}
			tempBlocks := node.TempReadBlocks + node.TempWrittenBlocks
			analysis.Diagnostics = append(analysis.Diagnostics,
				fmt.Sprintf("sort method=%s space=%v %s temp_read=%v temp_written=%v input_rows=%v",
					node.SortMethod, node.SortSpaceUsed, node.SortSpaceType, node.TempReadBlocks, node.TempWrittenBlocks, inputRows))
			if inputRows > budget.MaxSortInputRows {
				analysis.Violations = append(analysis.Violations, fmt.Sprintf("sort input rows %v exceed %v", inputRows, budget.MaxSortInputRows))
			}
			if tempBlocks > budget.MaxSortTempBlocks {
				analysis.Violations = append(analysis.Violations, fmt.Sprintf("sort temporary blocks %v exceed %v", tempBlocks, budget.MaxSortTempBlocks))
			}
			if node.SortSpaceUsed > budget.MaxSortSpaceKB {
				analysis.Violations = append(analysis.Violations, fmt.Sprintf("sort space %v %s exceeds %v", node.SortSpaceUsed, node.SortSpaceType, budget.MaxSortSpaceKB))
			}
		}
		analysis.Diagnostics = append(analysis.Diagnostics,
			fmt.Sprintf("plan node=%s relation=%s index=%s rows=%v loops=%v removed_filter=%v removed_recheck=%v buffers=%v/%v",
				node.NodeType, node.RelationName, node.IndexName, node.ActualRows, node.ActualLoops,
				node.RowsRemovedFilter, node.RowsRemovedRecheck, node.SharedHit, node.SharedRead))
		for _, child := range node.Plans {
			walk(child)
		}
	}
	walk(root)
	if analysis.ScanWork > budget.MaxScanWork {
		analysis.Violations = append(analysis.Violations,
			fmt.Sprintf("aggregate approval scan work %v exceeds %v", analysis.ScanWork, budget.MaxScanWork))
	}
	return analysis
}

func isApprovalScan(node explainNode, approvalIndexes map[string]bool) bool {
	switch node.NodeType {
	case "Seq Scan", "Index Scan", "Index Only Scan", "Bitmap Heap Scan", "Bitmap Index Scan", "Tid Scan":
	default:
		return false
	}
	if node.RelationName == "approval_records" {
		return true
	}
	return node.NodeType == "Bitmap Index Scan" && approvalIndexes[node.IndexName]
}

func checkExplain(t *testing.T, root explainNode, approvalIndexes map[string]bool, budget explainBudget) explainAnalysis {
	t.Helper()
	analysis := analyzeExplain(root, approvalIndexes, budget)
	for _, line := range analysis.Diagnostics {
		t.Log(line)
	}
	for _, violation := range analysis.Violations {
		t.Errorf("%s", violation)
	}
	if len(analysis.Violations) > 0 {
		t.FailNow()
	}
	return analysis
}

func TestExplainAnalyzerBitmapAndAggregateAccounting(t *testing.T) {
	approvalIndexes := map[string]bool{
		"approval_records_pkey":       true,
		"approval_records_agent_idx":  true,
		"approval_records_status_idx": true,
	}
	budget := explainBudget{
		MaxScanWork: 25000, MaxNodeScanWork: 25000, MaxSortInputRows: 5000,
		MaxSortTempBlocks: 1000, MaxSortSpaceKB: 10240, MaxBuffers: 5000,
	}

	t.Run("bitmap index without relation name", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 1,
			Plans: []explainNode{{NodeType: "Bitmap Index Scan", IndexName: "approval_records_pkey", ActualRows: 100, ActualLoops: 1}},
		}, approvalIndexes, budget)
		if got.ScanWork != 100 {
			t.Fatalf("scan work = %v, want 100", got.ScanWork)
		}
	})

	t.Run("unrelated bitmap index", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 1,
			Plans: []explainNode{{NodeType: "Bitmap Index Scan", IndexName: "other_table_idx", ActualRows: 100, ActualLoops: 1}},
		}, approvalIndexes, budget)
		if got.ScanWork != 0 {
			t.Fatalf("scan work = %v, want 0", got.ScanWork)
		}
	})

	t.Run("multiple bitmap scans all counted", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 1,
			Plans: []explainNode{
				{NodeType: "Bitmap Index Scan", IndexName: "approval_records_pkey", ActualRows: 60, ActualLoops: 1},
				{NodeType: "Bitmap Index Scan", IndexName: "approval_records_agent_idx", ActualRows: 60, ActualLoops: 1},
			},
		}, approvalIndexes, budget)
		if got.ScanWork != 120 {
			t.Fatalf("scan work = %v, want 120", got.ScanWork)
		}
	})

	t.Run("aggregate violation despite passing nodes", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 1,
			Plans: []explainNode{
				{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 20000, ActualLoops: 1},
				{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 20000, ActualLoops: 1},
			},
		}, approvalIndexes, budget)
		if got.ScanWork != 40000 || len(got.Violations) == 0 {
			t.Fatalf("scan work = %v, violations = %v", got.ScanWork, got.Violations)
		}
	})

	t.Run("rows multiplied by loops", func(t *testing.T) {
		got := analyzeExplain(explainNode{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 10, ActualLoops: 5}, approvalIndexes, budget)
		if got.ScanWork != 50 {
			t.Fatalf("scan work = %v, want 50", got.ScanWork)
		}
	})

	t.Run("rows removed by filter", func(t *testing.T) {
		got := analyzeExplain(explainNode{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 10, RowsRemovedFilter: 5, ActualLoops: 1}, approvalIndexes, budget)
		if got.ScanWork != 15 {
			t.Fatalf("scan work = %v, want 15", got.ScanWork)
		}
	})

	t.Run("rows removed by index recheck", func(t *testing.T) {
		got := analyzeExplain(explainNode{NodeType: "Bitmap Heap Scan", RelationName: "approval_records", ActualRows: 10, RowsRemovedRecheck: 5, ActualLoops: 1}, approvalIndexes, budget)
		if got.ScanWork != 15 {
			t.Fatalf("scan work = %v, want 15", got.ScanWork)
		}
	})

	t.Run("bitmap index plus heap", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 1,
			Plans: []explainNode{
				{NodeType: "Bitmap Heap Scan", RelationName: "approval_records", ActualRows: 80, RowsRemovedRecheck: 20, ActualLoops: 1},
				{NodeType: "Bitmap Index Scan", IndexName: "approval_records_pkey", ActualRows: 100, ActualLoops: 1},
			},
		}, approvalIndexes, budget)
		if got.ScanWork != 200 {
			t.Fatalf("scan work = %v, want 200", got.ScanWork)
		}
	})

	t.Run("acceptable plan", func(t *testing.T) {
		got := analyzeExplain(explainNode{NodeType: "Limit", SharedHit: 2, Plans: []explainNode{{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 100, ActualLoops: 1}}}, approvalIndexes, budget)
		if got.ScanWork != 100 || len(got.Violations) != 0 {
			t.Fatalf("scan work = %v, violations = %v", got.ScanWork, got.Violations)
		}
	})

	t.Run("root buffers not double counted", func(t *testing.T) {
		got := analyzeExplain(explainNode{
			NodeType: "Limit", SharedHit: 100, SharedRead: 0,
			Plans: []explainNode{{NodeType: "Index Scan", RelationName: "approval_records", ActualRows: 1, ActualLoops: 1, SharedHit: 1000}},
		}, approvalIndexes, budget)
		if got.Buffers != 100 {
			t.Fatalf("buffers = %v, want root-only 100", got.Buffers)
		}
	})
}

func TestDurableAuditVerificationSnapshotIsolation(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	_, ledger, store := h.open(t, clock)
	defer store.Close()
	ctx := context.Background()
	tx, err := h.admin.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var beforeSequence int64
	if err := tx.QueryRowContext(ctx, `SELECT sequence FROM public.audit_chain_head WHERE id = 1`).Scan(&beforeSequence); err != nil {
		t.Fatal(err)
	}
	var beforeCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.audit_events`).Scan(&beforeCount); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.AppendContext(ctx, audit.Event{
		Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
		ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		ReasonCode:        audit.ReasonAllowed,
	}); err != nil {
		t.Fatal(err)
	}
	var duringSequence int64
	if err := tx.QueryRowContext(ctx, `SELECT sequence FROM public.audit_chain_head WHERE id = 1`).Scan(&duringSequence); err != nil {
		t.Fatal(err)
	}
	var duringCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.audit_events`).Scan(&duringCount); err != nil {
		t.Fatal(err)
	}
	if duringSequence != beforeSequence || duringCount != beforeCount {
		t.Fatalf("repeatable-read snapshot changed: %d/%d -> %d/%d", beforeSequence, beforeCount, duringSequence, duringCount)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var afterSequence int64
	if err := h.admin.QueryRowContext(ctx, `SELECT sequence FROM public.audit_chain_head WHERE id = 1`).Scan(&afterSequence); err != nil {
		t.Fatal(err)
	}
	if afterSequence != beforeSequence+1 {
		t.Fatalf("head after append = %d, want %d", afterSequence, beforeSequence+1)
	}
	if err := store.VerifyContext(ctx); err != nil {
		t.Fatal(err)
	}
}
