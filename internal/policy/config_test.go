package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExamplePolicy(t *testing.T) {
	e, err := Load(repoFile(t, "examples", "config", "policy.example.json"), exampleTools(t))
	if err != nil {
		t.Fatalf("the shipped example policy does not load: %v", err)
	}
	if e.Version() != SupportedVersion {
		t.Errorf("Version() = %d, want %d", e.Version(), SupportedVersion)
	}
	if e.Agents() != 3 {
		t.Errorf("Agents() = %d, want 3", e.Agents())
	}
	if e.ToolMappings() != 3 {
		t.Errorf("ToolMappings() = %d, want 3", e.ToolMappings())
	}

	reader := principalFor(t, "reader_bot", 1)
	got := e.Evaluate(Input{
		Principal: reader,
		Tool:      readTool(),
		Arguments: map[string]any{"tenant_id": "t_demo"},
	})
	if got.Outcome != OutcomeAllow || got.Reason != ReasonAllowed {
		t.Fatalf("example read decision = %+v, want ALLOW/%s", got, ReasonAllowed)
	}
	got = e.Evaluate(Input{
		Principal: reader,
		Tool:      writeTool(),
		Arguments: map[string]any{"tenant_id": "t_demo"},
	})
	if got.Outcome != OutcomeRequireApproval || got.Reason != ReasonApprovalRequired {
		t.Fatalf("example write decision = %+v, want REQUIRE_APPROVAL/%s", got, ReasonApprovalRequired)
	}
}

func TestParseMinimalPolicy(t *testing.T) {
	e, err := Parse([]byte(minimalPolicy), anyOf("orders.lookup"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if e.Version() != SupportedVersion || e.Agents() != 1 || e.ToolMappings() != 1 {
		t.Fatalf("engine counts = version %d agents %d tools %d", e.Version(), e.Agents(), e.ToolMappings())
	}
}

func TestParseRejectsBadDocuments(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		sentinel error
		kind     LoadKind
	}{
		{
			name:     "root is not an object",
			data:     []byte(`[]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "empty object",
			data:     []byte(`{}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "trailing data",
			data:     []byte(minimalPolicy + `x`),
			sentinel: ErrInvalidConfigJSON,
			kind:     KindSyntax,
		},
		{
			name:     "duplicate top-level key",
			data:     []byte(`{"policy_version":1,"policy_version":1,"tool_tenant_fields":` + minimalMappings + `,"agents":` + minimalAgents + `}`),
			sentinel: ErrInvalidConfigJSON,
			kind:     KindSyntax,
		},
		{
			name:     "duplicate nested key",
			data:     policyDoc("1", `[{"tool_name":"orders.lookup","tool_name":"orders.lookup","field":"tenant_id"}]`, minimalAgents),
			sentinel: ErrInvalidConfigJSON,
			kind:     KindSyntax,
		},
		{
			name:     "byte order mark",
			data:     append(append([]byte{}, utf8BOM...), []byte(minimalPolicy)...),
			sentinel: ErrInvalidConfigJSON,
			kind:     KindSyntax,
		},
		{
			name:     "unsupported version",
			data:     policyDoc("2", minimalMappings, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "version string",
			data:     policyDoc(`"1"`, minimalMappings, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "version float",
			data:     policyDoc("1.0", minimalMappings, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "missing version",
			data:     []byte(`{"tool_tenant_fields":` + minimalMappings + `,"agents":` + minimalAgents + `}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "missing mappings",
			data:     []byte(`{"policy_version":1,"agents":` + minimalAgents + `}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "missing agents",
			data:     []byte(`{"policy_version":1,"tool_tenant_fields":` + minimalMappings + `}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "unknown top-level field",
			data:     []byte(`{"policy_version":1,"tool_tenant_fields":` + minimalMappings + `,"agents":` + minimalAgents + `,"extra":true}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mappings not an array",
			data:     policyDoc("1", `{}`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping not an object",
			data:     policyDoc("1", `["orders.lookup"]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping missing tool name",
			data:     policyDoc("1", `[{"field":"tenant_id"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping missing field",
			data:     policyDoc("1", `[{"tool_name":"orders.lookup"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping unknown field",
			data:     policyDoc("1", `[{"tool_name":"orders.lookup","field":"tenant_id","extra":1}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping tool name is not a string",
			data:     policyDoc("1", `[{"tool_name":7,"field":"tenant_id"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "mapping field is not a string",
			data:     policyDoc("1", `[{"tool_name":"orders.lookup","field":null}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "no tool mappings",
			data:     policyDoc("1", `[]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agents not an array",
			data:     policyDoc("1", minimalMappings, `{}`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agent not an object",
			data:     policyDoc("1", minimalMappings, `["reader_bot"]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agent missing ID",
			data:     policyDoc("1", minimalMappings, `[{"allowed_tenants":["t_demo"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agent missing tenants",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot"}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agent unknown field",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot","allowed_tenants":["t_demo"],"extra":1}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "agent ID is not a string",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":true,"allowed_tenants":["t_demo"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "tenants not an array",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot","allowed_tenants":"t_demo"}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "tenant not a string",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot","allowed_tenants":[7]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "no agents",
			data:     policyDoc("1", minimalMappings, `[]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name:     "invalid tool name",
			data:     policyDoc("1", `[{"tool_name":"Orders.lookup","field":"tenant_id"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindIdentity,
		},
		{
			name:     "invalid field name",
			data:     policyDoc("1", `[{"tool_name":"orders.lookup","field":"Tenant_ID"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindIdentity,
		},
		{
			name:     "unregistered tool",
			data:     policyDoc("1", `[{"tool_name":"other.tool","field":"tenant_id"}]`, minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindPermission,
		},
		{
			name:     "invalid agent ID",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"Reader_bot","allowed_tenants":["t_demo"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindIdentity,
		},
		{
			name:     "invalid tenant ID",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot","allowed_tenants":["T_DEMO"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindIdentity,
		},
		{
			name:     "empty tenant grant list",
			data:     policyDoc("1", minimalMappings, `[{"agent_id":"reader_bot","allowed_tenants":[]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name: "duplicate tool mapping",
			data: policyDoc("1",
				`[{"tool_name":"orders.lookup","field":"tenant_id"},{"tool_name":"orders.lookup","field":"tenant_id"}]`,
				minimalAgents),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name: "duplicate agent",
			data: policyDoc("1", minimalMappings,
				`[{"agent_id":"reader_bot","allowed_tenants":["t_demo"]},{"agent_id":"reader_bot","allowed_tenants":["t_other"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
		{
			name: "duplicate tenant grant",
			data: policyDoc("1", minimalMappings,
				`[{"agent_id":"reader_bot","allowed_tenants":["t_demo","t_demo"]}]`),
			sentinel: ErrInvalidConfig,
			kind:     KindStructure,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := Parse(tc.data, anyOf("orders.lookup"))
			if err == nil || e != nil {
				t.Fatalf("Parse = %v, %v; want nil engine and an error", e, err)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is(%v) = false; error is %v", tc.sentinel, err)
			}
			le, ok := AsLoadError(err)
			if !ok || le == nil {
				t.Fatalf("AsLoadError(%v) = false", err)
			}
			if le.Kind != tc.kind {
				t.Errorf("LoadError.Kind = %s, want %s (%v)", le.Kind, tc.kind, err)
			}
		})
	}
}

func TestNewRejectsBadConfigs(t *testing.T) {
	valid := testConfig()
	exists := anyOf("accounts.close", "orders.lookup", "payments.refund")

	tooManyMappings := valid
	tooManyMappings.ToolTenantFields = make([]ToolTenantField, 0, MaxToolMappings+1)
	for i := 0; i <= MaxToolMappings; i++ {
		tooManyMappings.ToolTenantFields = append(tooManyMappings.ToolTenantFields,
			ToolTenantField{ToolName: fmt.Sprintf("tool%d", i), Field: "tenant_id"})
	}

	tooManyAgents := valid
	tooManyAgents.Agents = make([]AgentPolicy, 0, MaxAgents+1)
	for i := 0; i <= MaxAgents; i++ {
		tooManyAgents.Agents = append(tooManyAgents.Agents,
			AgentPolicy{AgentID: fmt.Sprintf("agent%d", i), AllowedTenants: []string{"t_demo"}})
	}

	tooManyTenants := valid
	tenants := make([]string, 0, MaxTenantsPerAgent+1)
	for i := 0; i <= MaxTenantsPerAgent; i++ {
		tenants = append(tenants, fmt.Sprintf("t_%d", i))
	}
	tooManyTenants.Agents = []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: tenants}}

	tests := []struct {
		name   string
		cfg    Config
		exists func(string) bool
		kind   LoadKind
	}{
		{
			name:   "nil callback",
			cfg:    valid,
			exists: nil,
			kind:   KindPermission,
		},
		{
			name:   "unsupported version",
			cfg:    Config{Version: 2, ToolTenantFields: valid.ToolTenantFields, Agents: valid.Agents},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name:   "no mappings",
			cfg:    Config{Version: 1, Agents: valid.Agents},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name:   "too many mappings",
			cfg:    tooManyMappings,
			exists: exists,
			kind:   KindStructure,
		},
		{
			name:   "no agents",
			cfg:    Config{Version: 1, ToolTenantFields: valid.ToolTenantFields},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name:   "too many agents",
			cfg:    tooManyAgents,
			exists: exists,
			kind:   KindStructure,
		},
		{
			name: "invalid tool name",
			cfg: Config{Version: 1,
				ToolTenantFields: []ToolTenantField{{ToolName: "Orders.lookup", Field: "tenant_id"}},
				Agents:           []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}}},
			exists: exists,
			kind:   KindIdentity,
		},
		{
			name: "invalid field name",
			cfg: Config{Version: 1,
				ToolTenantFields: []ToolTenantField{{ToolName: "orders.lookup", Field: "Tenant_ID"}},
				Agents:           []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}}},
			exists: exists,
			kind:   KindIdentity,
		},
		{
			name: "unregistered tool",
			cfg: Config{Version: 1,
				ToolTenantFields: []ToolTenantField{{ToolName: "other.tool", Field: "tenant_id"}},
				Agents:           []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}}},
			exists: exists,
			kind:   KindPermission,
		},
		{
			name: "duplicate mapping",
			cfg: Config{Version: 1,
				ToolTenantFields: []ToolTenantField{
					{ToolName: "orders.lookup", Field: "tenant_id"},
					{ToolName: "orders.lookup", Field: "tenant_id"},
				},
				Agents: []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}}},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name: "invalid agent ID",
			cfg: Config{Version: 1,
				ToolTenantFields: valid.ToolTenantFields,
				Agents:           []AgentPolicy{{AgentID: "Reader_bot", AllowedTenants: []string{"t_demo"}}}},
			exists: exists,
			kind:   KindIdentity,
		},
		{
			name: "duplicate agent",
			cfg: Config{Version: 1,
				ToolTenantFields: valid.ToolTenantFields,
				Agents: []AgentPolicy{
					{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}},
					{AgentID: "reader_bot", AllowedTenants: []string{"t_other"}},
				}},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name: "no tenants",
			cfg: Config{Version: 1,
				ToolTenantFields: valid.ToolTenantFields,
				Agents:           []AgentPolicy{{AgentID: "reader_bot"}}},
			exists: exists,
			kind:   KindStructure,
		},
		{
			name:   "too many tenants",
			cfg:    tooManyTenants,
			exists: exists,
			kind:   KindStructure,
		},
		{
			name: "invalid tenant",
			cfg: Config{Version: 1,
				ToolTenantFields: valid.ToolTenantFields,
				Agents:           []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"T_DEMO"}}}},
			exists: exists,
			kind:   KindIdentity,
		},
		{
			name: "duplicate tenant",
			cfg: Config{Version: 1,
				ToolTenantFields: valid.ToolTenantFields,
				Agents: []AgentPolicy{{AgentID: "reader_bot",
					AllowedTenants: []string{"t_demo", "t_demo"}}}},
			exists: exists,
			kind:   KindStructure,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(tc.cfg, tc.exists)
			if err == nil || e != nil {
				t.Fatalf("New = %v, %v; want nil engine and an error", e, err)
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("errors.Is(ErrInvalidConfig) = false: %v", err)
			}
			le, ok := AsLoadError(err)
			if !ok || le.Kind != tc.kind {
				t.Fatalf("LoadError = %+v, want kind %s", le, tc.kind)
			}
		})
	}
}

func TestNewCopiesConfiguration(t *testing.T) {
	cfg := testConfig()
	e, err := New(cfg, exampleTools(t))
	if err != nil {
		t.Fatal(err)
	}

	cfg.ToolTenantFields[1].Field = "other_id"
	cfg.Agents[0].AllowedTenants[0] = "t_other"

	admin := principalFor(t, "admin_bot", 4)
	got := e.Evaluate(Input{
		Principal: admin,
		Tool:      readTool(),
		Arguments: map[string]any{"tenant_id": "t_demo"},
	})
	if got.Outcome != OutcomeAllow || got.Reason != ReasonAllowed {
		t.Fatalf("mutating Config changed the engine: got %+v", got)
	}
}

func TestLoadPolicyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(minimalPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Load(path, anyOf("orders.lookup"))
	if err != nil || e == nil {
		t.Fatalf("Load: %v, %v", e, err)
	}
}

func TestLoadPolicyFileProblems(t *testing.T) {
	dir := t.TempDir()
	exact := make([]byte, MaxFileBytes)
	copy(exact, minimalPolicy)
	for i := len(minimalPolicy); i < len(exact); i++ {
		exact[i] = ' '
	}
	paths := map[string][]byte{
		"exact limit": exact,
		"over limit":  append(append([]byte{}, exact...), ' '),
		"bad JSON":    []byte(`{`),
	}
	for name, data := range paths {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		e, err := Load(path, anyOf("orders.lookup"))
		switch name {
		case "exact limit":
			if err != nil || e == nil {
				t.Errorf("exact-size file: %v, %v; want success", e, err)
			}
		default:
			if err == nil || e != nil {
				t.Errorf("%s: %v, %v; want nil engine and an error", name, e, err)
			}
			if !errors.Is(err, ErrConfigFile) && !errors.Is(err, ErrInvalidConfigJSON) {
				t.Errorf("%s: error %v is not classified", name, err)
			}
		}
	}

	if e, err := Load(filepath.Join(dir, "missing.json"), anyOf("orders.lookup")); err == nil || e != nil {
		t.Errorf("missing file: %v, %v; want an error", e, err)
	} else if !errors.Is(err, ErrConfigFile) {
		t.Errorf("missing file error is not KindFile: %v", err)
	}
	if e, err := Load(dir, anyOf("orders.lookup")); err == nil || e != nil {
		t.Errorf("directory: %v, %v; want an error", e, err)
	} else if !errors.Is(err, ErrConfigFile) {
		t.Errorf("directory error is not KindFile: %v", err)
	}
}

func TestParseLimits(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{
			name: "input too large",
			data: append([]byte(minimalPolicy), bytes.Repeat([]byte(" "), MaxFileBytes)...),
			want: ErrConfigFile,
		},
		{
			name: "string too long",
			data: policyDoc("1", minimalMappings,
				`[{"agent_id":"reader_bot","allowed_tenants":["t_demo"],"pad":"`+strings.Repeat("x", MaxStringBytes+1)+`"}]`),
			want: ErrInvalidConfigJSON,
		},
		{
			name: "array too long",
			data: policyDoc("1", minimalMappings,
				`[{"agent_id":"reader_bot","allowed_tenants":[`+strings.Repeat(`"t_demo",`, MaxTenantsPerAgent)+`"t_demo"]}]`),
			want: ErrInvalidConfigJSON,
		},
		{
			name: "too deep",
			data: []byte(`{"policy_version":1,"tool_tenant_fields":[],"agents":[],"x":[[[[]]]]}`),
			want: ErrInvalidConfigJSON,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := Parse(tc.data, anyOf("orders.lookup"))
			if err == nil || e != nil {
				t.Fatalf("Parse = %v, %v; want refusal", e, err)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("errors.Is(%v) = false: %v", tc.want, err)
			}
		})
	}
}

func TestIdentifierRules(t *testing.T) {
	validTenants := []string{"t_a", "t_0", "t_demo", "t_" + strings.Repeat("a", 32)}
	invalidTenants := []string{"", "t_", "T_demo", "t_Demo", "t-demo", "x_demo", "t_ä", "t_" + strings.Repeat("a", 33), "t_demo "}
	for _, s := range validTenants {
		if !ValidTenantID(s) {
			t.Errorf("ValidTenantID(%q) = false, want true", s)
		}
	}
	for _, s := range invalidTenants {
		if ValidTenantID(s) {
			t.Errorf("ValidTenantID(%q) = true, want false", s)
		}
	}

	validFields := []string{"a", "tenant_id", "a1_b", "z" + strings.Repeat("_", MaxArgumentFieldLen-1)}
	invalidFields := []string{"", "Tenant_id", "1tenant", "_tenant", "tenant.id", "tenant-id", "tenant id", strings.Repeat("a", MaxArgumentFieldLen+1)}
	for _, s := range validFields {
		if !ValidArgumentField(s) {
			t.Errorf("ValidArgumentField(%q) = false, want true", s)
		}
	}
	for _, s := range invalidFields {
		if ValidArgumentField(s) {
			t.Errorf("ValidArgumentField(%q) = true, want false", s)
		}
	}
}
