package policy

import (
	"bytes"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

func repoFile(t testing.TB, elem ...string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	return filepath.Join(append([]string{filepath.Dir(file), "..", ".."}, elem...)...)
}

func exampleTools(t testing.TB) func(string) bool {
	t.Helper()
	reg, err := registry.Load(repoFile(t, "examples", "config", "tools.json"))
	if err != nil {
		t.Fatalf("example registry: %v", err)
	}
	return reg.Has
}

func anyOf(names ...string) func(string) bool {
	return func(s string) bool {
		for _, name := range names {
			if name == s {
				return true
			}
		}
		return false
	}
}

func genKey(t testing.TB, seed byte) authn.Key {
	t.Helper()
	raw := make([]byte, 256)
	for i := range raw {
		raw[i] = seed + byte(i*5)
	}
	k, err := authn.GenerateKey(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func principalFor(t testing.TB, agentID string, seed byte) authn.Principal {
	t.Helper()
	k := genKey(t, seed)
	a, err := authn.New([]authn.KeyEntry{{AgentID: agentID, KeyID: k.ID, Hash: k.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Authenticate(k.Token)
	if err != nil {
		t.Fatalf("authenticate %s: %v", agentID, err)
	}
	return p
}

func testConfig() Config {
	return Config{
		Version: SupportedVersion,
		ToolTenantFields: []ToolTenantField{
			{ToolName: "accounts.close", Field: "tenant_id"},
			{ToolName: "orders.lookup", Field: "tenant_id"},
			{ToolName: "payments.refund", Field: "tenant_id"},
		},
		Agents: []AgentPolicy{
			{AgentID: "admin_bot", AllowedTenants: []string{"t_demo"}},
			{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}},
			{AgentID: "support_bot", AllowedTenants: []string{"t_demo", "t_other"}},
		},
	}
}

func testEngine(t testing.TB) *Engine {
	t.Helper()
	e, err := New(testConfig(), exampleTools(t))
	if err != nil {
		t.Fatalf("New(testConfig): %v", err)
	}
	return e
}

func readTool() registry.ToolInfo {
	return registry.ToolInfo{Name: "orders.lookup", Risk: registry.RiskRead}
}

func writeTool() registry.ToolInfo {
	return registry.ToolInfo{Name: "payments.refund", Risk: registry.RiskWrite}
}

const (
	minimalMappings = `[{"tool_name":"orders.lookup","field":"tenant_id"}]`
	minimalAgents   = `[{"agent_id":"reader_bot","allowed_tenants":["t_demo"]}]`
	minimalPolicy   = `{"policy_version":1,"tool_tenant_fields":` + minimalMappings + `,"agents":` + minimalAgents + `}`
)

func policyDoc(version, mappings, agents string) []byte {
	return []byte(`{"policy_version":` + version + `,"tool_tenant_fields":` + mappings + `,"agents":` + agents + `}`)
}
