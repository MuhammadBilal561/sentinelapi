package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEvaluationReasonsDoNotContainInputValues(t *testing.T) {
	e := testEngine(t)
	admin := principalFor(t, "admin_bot", 4)
	const canary = "t_canary_secret"

	got := e.Evaluate(Input{
		Principal: admin,
		Tool:      readTool(),
		Arguments: map[string]any{
			"tenant_id": canary,
			"agent_id":  "support_bot",
			"secret":    "argument-canary-secret",
		},
	})
	if got.Outcome != OutcomeDeny {
		t.Fatalf("unexpected outcome: %+v", got)
	}
	for _, needle := range []string{canary, "argument-canary-secret", "support_bot", "admin_bot"} {
		if strings.Contains(got.Reason.String(), needle) {
			t.Errorf("reason %q contains %q", got.Reason, needle)
		}
	}
}

func TestConfigurationErrorsDoNotEchoPolicyValues(t *testing.T) {
	const canary = "t_canarysecret"
	cfg := testConfig()
	cfg.Agents = []AgentPolicy{{
		AgentID:        "reader_bot",
		AllowedTenants: []string{canary, canary},
	}}
	_, err := New(cfg, exampleTools(t))
	if err == nil {
		t.Fatal("duplicate tenant grant was accepted")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("configuration error leaked a tenant value: %v", err)
	}
	le, ok := AsLoadError(err)
	if !ok || le.Kind != KindStructure {
		t.Fatalf("New error = %+v, want KindStructure", le)
	}

	_, err = Parse(policyDoc("1", minimalMappings,
		`[{"agent_id":"reader_bot","allowed_tenants":["t_demo"],"leaked":"`+canary+`"}]`),
		anyOf("orders.lookup"))
	if err == nil {
		t.Fatal("unknown field with a secret-looking value was accepted")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("parse error leaked an input value: %v", err)
	}

	_, err = New(Config{
		Version: 1,
		ToolTenantFields: []ToolTenantField{{
			ToolName: "other.tool",
			Field:    "tenant_id",
		}},
		Agents: []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}},
	}, anyOf("orders.lookup"))
	if err == nil {
		t.Fatal("unregistered tool was accepted")
	}
	if strings.Contains(err.Error(), "other.tool") {
		t.Fatalf("permission error leaked a tool name: %v", err)
	}
}

func TestConfigurationErrorsDoNotEchoUnknownFieldNames(t *testing.T) {
	tests := []struct {
		name      string
		key       string
		atRoot    bool
		wantWhere string
	}{
		{
			name:      "tool-looking key",
			key:       "payments.refund",
			wantWhere: "agents[0]",
		},
		{
			name:      "newline in key",
			key:       "tenant\nid",
			wantWhere: "agents[0]",
		},
		{
			name:      "control characters in key",
			key:       "\x00ERROR: forged\x1b[31m",
			atRoot:    true,
			wantWhere: "$",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(tc.key)
			if err != nil {
				t.Fatalf("marshal key: %v", err)
			}
			var data []byte
			if tc.atRoot {
				data = []byte(`{"policy_version":1,"tool_tenant_fields":` + minimalMappings +
					`,"agents":` + minimalAgents + `,` + string(encoded) + `:true}`)
			} else {
				data = policyDoc("1", minimalMappings,
					`[{"agent_id":"reader_bot","allowed_tenants":["t_demo"],`+string(encoded)+`:true}]`)
			}

			e, err := Parse(data, anyOf("orders.lookup"))
			if err == nil || e != nil {
				t.Fatalf("Parse = %v, %v; want nil engine and an error", e, err)
			}
			le, ok := AsLoadError(err)
			if !ok || le == nil {
				t.Fatalf("AsLoadError(%v) = false", err)
			}
			if le.Kind != KindStructure {
				t.Fatalf("LoadError.Kind = %s, want %s", le.Kind, KindStructure)
			}
			if le.Where != tc.wantWhere {
				t.Errorf("LoadError.Where = %q, want %q", le.Where, tc.wantWhere)
			}

			errText := err.Error()
			if !strings.Contains(errText, tc.wantWhere) {
				t.Errorf("error text %q does not include safe location %q", errText, tc.wantWhere)
			}
			for _, forbidden := range []string{tc.key, "\n", "\r", "\x00", "\x1b", "ERROR: forged"} {
				if strings.Contains(errText, forbidden) {
					t.Errorf("error text %q contains forbidden key content %q", errText, forbidden)
				}
				if strings.Contains(le.Where, forbidden) {
					t.Errorf("LoadError.Where %q contains forbidden key content %q", le.Where, forbidden)
				}
			}
		})
	}
}

func TestErrorsRemainClassified(t *testing.T) {
	_, err := Parse([]byte(`{`), anyOf("orders.lookup"))
	if !errors.Is(err, ErrInvalidConfigJSON) {
		t.Fatalf("syntax error is not ErrInvalidConfigJSON: %v", err)
	}
	_, err = Parse([]byte(`{}`), anyOf("orders.lookup"))
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("structure error is not ErrInvalidConfig: %v", err)
	}
}
