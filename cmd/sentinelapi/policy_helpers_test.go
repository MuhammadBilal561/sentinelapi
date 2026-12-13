package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func testPolicyJSON() []byte {
	type mapping struct {
		ToolName string `json:"tool_name"`
		Field    string `json:"field"`
	}
	type agent struct {
		AgentID        string   `json:"agent_id"`
		AllowedTenants []string `json:"allowed_tenants"`
	}
	b, err := json.Marshal(map[string]any{
		"policy_version": 1,
		"tool_tenant_fields": []mapping{
			{ToolName: "orders.lookup", Field: "tenant_id"},
			{ToolName: "payments.refund", Field: "tenant_id"},
			{ToolName: "accounts.close", Field: "tenant_id"},
		},
		"agents": []agent{
			{AgentID: testReaderAgent, AllowedTenants: []string{"t_acme"}},
			{AgentID: testSupportAgent, AllowedTenants: []string{"t_acme"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return b
}

func writePolicy(t testing.TB, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validPolicyPath(t testing.TB) string {
	t.Helper()
	return writePolicy(t, testPolicyJSON())
}

func examplePolicyPath() string {
	return filepath.Join(repoRoot(), "examples", "config", "policy.example.json")
}
