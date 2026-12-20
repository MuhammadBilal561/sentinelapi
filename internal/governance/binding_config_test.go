package governance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

func exampleRegistryDocument(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func registryFromDocument(t *testing.T, doc map[string]any) *registry.Registry {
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

func paymentResource(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	tools := doc["tools"].([]any)
	for _, raw := range tools {
		tool := raw.(map[string]any)
		if tool["name"] == "payments.refund" {
			return tool["resource"].(map[string]any)
		}
	}
	t.Fatal("payments.refund resource not found")
	return nil
}

func registryWithPaymentResource(t *testing.T, mutate func(map[string]any)) *registry.Registry {
	t.Helper()
	doc := exampleRegistryDocument(t)
	mutate(paymentResource(t, doc))
	return registryFromDocument(t, doc)
}

func configuredPolicy(t *testing.T, reg *registry.Registry, mappings map[string]string, grants map[string][]string) *policy.Engine {
	t.Helper()
	mappingList := make([]any, 0, len(mappings))
	for tool, field := range mappings {
		mappingList = append(mappingList, map[string]any{"tool_name": tool, "field": field})
	}
	agentList := make([]any, 0, len(grants))
	for agent, tenants := range grants {
		agentList = append(agentList, map[string]any{"agent_id": agent, "allowed_tenants": tenants})
	}
	doc := map[string]any{
		"policy_version":     1,
		"tool_tenant_fields": mappingList,
		"agents":             agentList,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Parse(data, reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func configuredService(t *testing.T, reg *registry.Registry, pol *policy.Engine, own ownership.Provider, ledger *audit.Ledger, approvals *approval.Manager, execs *executor.Registry) *Service {
	t.Helper()
	svc, err := New(Config{Registry: reg, Policy: pol, Approvals: approvals, Executors: execs, Ownership: own, Audit: ledger})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func configuredFixture(t *testing.T) (*approval.Manager, *audit.Ledger, *executor.Registry, *trackingOwnership, *spyExecutor) {
	t.Helper()
	ledger := testLedger(t, 1000)
	approvals := testApprovals(t, ledger, 100)
	spy := &spyExecutor{}
	execs, err := executor.NewRegistry(
		executor.Registration{ID: executor.MockOrdersID, Executor: spy},
		executor.Registration{ID: executor.MockPaymentsID, Executor: spy},
		executor.Registration{ID: executor.MockAccountsID, Executor: spy},
	)
	if err != nil {
		t.Fatal(err)
	}
	return approvals, ledger, execs, &trackingOwnership{owner: "t_acme"}, spy
}

func bindingArgs() map[string]any {
	return map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "t_acme"}
}

func createBoundApproval(t *testing.T, svc *Service) approval.Approval {
	t.Helper()
	result, err := svc.Execute(context.Background(), ExecuteRequest{
		Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Approval == nil {
		t.Fatal("approval result is missing")
	}
	return approval.Approval{ID: result.Approval.ID}
}

func TestAuthorizationBindingFollowsLoadedConfiguration(t *testing.T) {
	baseReg := registryWithPaymentResource(t, func(map[string]any) {})
	basePolicy := configuredPolicy(t, baseReg,
		map[string]string{"payments.refund": "tenant_id"},
		map[string][]string{"support_bot": {"t_acme"}})

	t.Run("unchanged configuration consumes", func(t *testing.T) {
		approvals, ledger, execs, own, spy := configuredFixture(t)
		svc := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
		created := createBoundApproval(t, svc)
		approve(t, approvals, created.ID)
		if _, err := svc.Execute(context.Background(), ExecuteRequest{
			Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
		}); err != nil {
			t.Fatal(err)
		}
		if spy.Calls() != 1 {
			t.Fatalf("executor calls = %d, want 1", spy.Calls())
		}
	})

	registryCases := map[string]func(map[string]any){
		"resource mode": func(r map[string]any) {
			r["mode"] = "none"
			delete(r, "type")
			delete(r, "id_field")
			delete(r, "tenant_field")
		},
		"resource type":         func(r map[string]any) { r["type"] = "account" },
		"resource id field":     func(r map[string]any) { r["id_field"] = "reason" },
		"resource tenant field": func(r map[string]any) { r["tenant_field"] = "reason" },
	}
	for name, mutate := range registryCases {
		t.Run("registry "+name, func(t *testing.T) {
			approvals, ledger, execs, own, spy := configuredFixture(t)
			svcA := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
			created := createBoundApproval(t, svcA)
			approve(t, approvals, created.ID)
			changedReg := registryWithPaymentResource(t, mutate)
			svcB := configuredService(t, changedReg, basePolicy, own, ledger, approvals, execs)
			_, err := svcB.Execute(context.Background(), ExecuteRequest{
				Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
			})
			requireCode(t, err, CodeApprovalMismatch)
			stored, _ := approvals.Get(created.ID)
			if stored.Status != approval.Approved || spy.Calls() != 0 {
				t.Fatalf("status = %s, calls = %d", stored.Status, spy.Calls())
			}
		})
	}

	t.Run("policy tenant field", func(t *testing.T) {
		approvals, ledger, execs, own, spy := configuredFixture(t)
		svcA := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
		created := createBoundApproval(t, svcA)
		approve(t, approvals, created.ID)
		changedPolicy := configuredPolicy(t, baseReg,
			map[string]string{"payments.refund": "reason"},
			map[string][]string{"support_bot": {"t_acme"}})
		svcB := configuredService(t, baseReg, changedPolicy, own, ledger, approvals, execs)
		_, err := svcB.Execute(context.Background(), ExecuteRequest{
			Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
		})
		requireCode(t, err, CodeApprovalMismatch)
		if stored, _ := approvals.Get(created.ID); stored.Status != approval.Approved || spy.Calls() != 0 {
			t.Fatalf("status = %s, calls = %d", stored.Status, spy.Calls())
		}
	})

	t.Run("policy grant removed denies", func(t *testing.T) {
		approvals, ledger, execs, own, spy := configuredFixture(t)
		svcA := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
		created := createBoundApproval(t, svcA)
		approve(t, approvals, created.ID)
		denyingPolicy := configuredPolicy(t, baseReg,
			map[string]string{"payments.refund": "tenant_id"},
			map[string][]string{"support_bot": {"t_other"}})
		svcB := configuredService(t, baseReg, denyingPolicy, own, ledger, approvals, execs)
		_, err := svcB.Execute(context.Background(), ExecuteRequest{
			Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
		})
		requireCode(t, err, CodePolicyDenied)
		if stored, _ := approvals.Get(created.ID); stored.Status != approval.Approved || spy.Calls() != 0 {
			t.Fatalf("status = %s, calls = %d", stored.Status, spy.Calls())
		}
	})

	t.Run("unrelated policy change remains consumable", func(t *testing.T) {
		approvals, ledger, execs, own, spy := configuredFixture(t)
		svcA := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
		created := createBoundApproval(t, svcA)
		approve(t, approvals, created.ID)
		unrelatedPolicy := configuredPolicy(t, baseReg,
			map[string]string{"payments.refund": "tenant_id", "orders.lookup": "order_id"},
			map[string][]string{"support_bot": {"t_acme"}, "reader_bot": {"t_other"}})
		svcB := configuredService(t, baseReg, unrelatedPolicy, own, ledger, approvals, execs)
		if _, err := svcB.Execute(context.Background(), ExecuteRequest{
			Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
		}); err != nil {
			t.Fatal(err)
		}
		if spy.Calls() != 1 {
			t.Fatalf("executor calls = %d, want 1", spy.Calls())
		}
	})

	t.Run("ownership change still denies", func(t *testing.T) {
		approvals, ledger, execs, own, spy := configuredFixture(t)
		svc := configuredService(t, baseReg, basePolicy, own, ledger, approvals, execs)
		created := createBoundApproval(t, svc)
		approve(t, approvals, created.ID)
		own.SetOwner("t_other")
		_, err := svc.Execute(context.Background(), ExecuteRequest{
			Principal: testPrincipal(t, "support_bot"), ToolName: "payments.refund", Arguments: bindingArgs(), ApprovalID: created.ID,
		})
		requireCode(t, err, CodeOwnershipDenied)
		if stored, _ := approvals.Get(created.ID); stored.Status != approval.Approved || spy.Calls() != 0 {
			t.Fatalf("status = %s, calls = %d", stored.Status, spy.Calls())
		}
	})
}
