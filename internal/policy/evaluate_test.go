package policy

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

func TestEvaluateReadWriteAndTenantDecisions(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	support := principalFor(t, "support_bot", 2)

	tests := []struct {
		name    string
		input   Input
		outcome Outcome
		reason  ReasonCode
	}{
		{
			name:    "read with exact tenant grant allows",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			outcome: OutcomeAllow,
			reason:  ReasonAllowed,
		},
		{
			name:    "write with exact tenant grant needs approval",
			input:   Input{Principal: support, Tool: writeTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeRequireApproval,
			reason:  ReasonApprovalRequired,
		},
		{
			name:    "read with another tenant denies",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
		{
			name:    "write without tenant grant denies instead of approving",
			input:   Input{Principal: reader, Tool: writeTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
		{
			name:    "missing tenant field denies",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"order_id": "ord_1"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantMissing,
		},
		{
			name:    "nil arguments deny",
			input:   Input{Principal: reader, Tool: readTool()},
			outcome: OutcomeDeny,
			reason:  ReasonInvalidArguments,
		},
		{
			name:    "number tenant denies",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": json.Number("1")}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotString,
		},
		{
			name:    "nil tenant denies",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": nil}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotString,
		},
		{
			name:    "empty tenant string is not a grant",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": ""}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := e.Evaluate(tc.input)
			if got.Outcome != tc.outcome || got.Reason != tc.reason {
				t.Fatalf("Evaluate = %s/%s, want %s/%s", got.Outcome, got.Reason, tc.outcome, tc.reason)
			}
		})
	}
}

func TestEvaluateCarriesEffectiveTenantField(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	cases := []struct {
		name  string
		input Input
		want  string
	}{
		{"allow", Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}}, "tenant_id"},
		{"require approval", Input{Principal: principalFor(t, "support_bot", 2), Tool: writeTool(), Arguments: map[string]any{"tenant_id": "t_demo"}}, "tenant_id"},
		{"tenant denied", Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_other"}}, "tenant_id"},
		{"nil arguments", Input{Principal: reader, Tool: readTool()}, "tenant_id"},
		{"unmapped tool", Input{Principal: reader, Tool: registry.ToolInfo{Name: "other.tool", Risk: registry.RiskRead}, Arguments: map[string]any{"tenant_id": "t_demo"}}, ""},
		{"unconfigured agent", Input{Principal: principalFor(t, "other_bot", 3), Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := e.Evaluate(tc.input).TenantField; got != tc.want {
				t.Fatalf("TenantField = %q, want %q", got, tc.want)
			}
		})
	}

	custom, err := New(Config{
		Version:          1,
		ToolTenantFields: []ToolTenantField{{ToolName: "orders.lookup", Field: "account_tenant"}},
		Agents:           []AgentPolicy{{AgentID: "reader_bot", AllowedTenants: []string{"t_demo"}}},
	}, exampleTools(t))
	if err != nil {
		t.Fatal(err)
	}
	got := custom.Evaluate(Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"account_tenant": "t_demo"}})
	if got.TenantField != "account_tenant" || got.Outcome != OutcomeAllow {
		t.Fatalf("custom evaluation = %+v", got)
	}
}
func TestEvaluateIdentityToolAndRiskFailClosed(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	other := principalFor(t, "other_bot", 3)

	tests := []struct {
		name   string
		engine *Engine
		input  Input
		reason ReasonCode
	}{
		{
			name:   "nil engine denies",
			engine: nil,
			input:  Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonEngineUnavailable,
		},
		{
			name:   "zero principal denies",
			engine: e,
			input:  Input{Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonInvalidPrincipal,
		},
		{
			name:   "unconfigured agent denies",
			engine: e,
			input:  Input{Principal: other, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonAgentNotConfigured,
		},
		{
			name:   "unmapped tool denies",
			engine: e,
			input:  Input{Principal: reader, Tool: registry.ToolInfo{Name: "other.tool", Risk: registry.RiskRead}, Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonToolNotMapped,
		},
		{
			name:   "empty tool name denies",
			engine: e,
			input:  Input{Principal: reader, Tool: registry.ToolInfo{Risk: registry.RiskRead}, Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonToolNotMapped,
		},
		{
			name:   "unknown risk denies",
			engine: e,
			input:  Input{Principal: reader, Tool: registry.ToolInfo{Name: "orders.lookup", Risk: registry.Risk("admin")}, Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonUnsupportedRisk,
		},
		{
			name:   "missing risk denies",
			engine: e,
			input:  Input{Principal: reader, Tool: registry.ToolInfo{Name: "orders.lookup"}, Arguments: map[string]any{"tenant_id": "t_demo"}},
			reason: ReasonUnsupportedRisk,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.engine.Evaluate(tc.input)
			if got.Outcome != OutcomeDeny || got.Reason != tc.reason {
				t.Fatalf("Evaluate = %s/%s, want DENY/%s", got.Outcome, got.Reason, tc.reason)
			}
		})
	}
}

func TestEvaluateIsExactAndDoesNotInheritGrants(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	support := principalFor(t, "support_bot", 2)
	admin := principalFor(t, "admin_bot", 4)

	tests := []struct {
		name    string
		input   Input
		outcome Outcome
		reason  ReasonCode
	}{
		{
			name:    "tenant case matters",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "T_DEMO"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
		{
			name:    "tool case matters",
			input:   Input{Principal: reader, Tool: registry.ToolInfo{Name: "Orders.lookup", Risk: registry.RiskRead}, Arguments: map[string]any{"tenant_id": "t_demo"}},
			outcome: OutcomeDeny,
			reason:  ReasonToolNotMapped,
		},
		{
			name:    "reader does not inherit support grant",
			input:   Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
		{
			name:    "admin does not inherit support grant",
			input:   Input{Principal: admin, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeDeny,
			reason:  ReasonTenantNotAllowed,
		},
		{
			name:    "support has its own second grant",
			input:   Input{Principal: support, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			outcome: OutcomeAllow,
			reason:  ReasonAllowed,
		},
		{
			name:    "support keeps its first grant",
			input:   Input{Principal: support, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			outcome: OutcomeAllow,
			reason:  ReasonAllowed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := e.Evaluate(tc.input)
			if got.Outcome != tc.outcome || got.Reason != tc.reason {
				t.Fatalf("Evaluate = %s/%s, want %s/%s", got.Outcome, got.Reason, tc.outcome, tc.reason)
			}
		})
	}
}

func TestArgumentsCannotOverrideIdentityOrRisk(t *testing.T) {
	e := testEngine(t)
	admin := principalFor(t, "admin_bot", 4)

	got := e.Evaluate(Input{
		Principal: admin,
		Tool:      readTool(),
		Arguments: map[string]any{
			"agent_id":  "support_bot",
			"tenant_id": "t_other",
			"risk":      "read",
			"executor":  "mock.anything",
		},
	})
	if got.Outcome != OutcomeDeny || got.Reason != ReasonTenantNotAllowed {
		t.Fatalf("arguments changed identity authority: got %s/%s, want DENY/%s", got.Outcome, got.Reason, ReasonTenantNotAllowed)
	}

	got = e.Evaluate(Input{
		Principal: admin,
		Tool:      readTool(),
		Arguments: map[string]any{"tenant_id": "t_demo", "risk": "write"},
	})
	if got.Outcome != OutcomeAllow || got.Reason != ReasonAllowed {
		t.Fatalf("arguments changed trusted read risk: got %s/%s, want ALLOW/%s", got.Outcome, got.Reason, ReasonAllowed)
	}

	got = e.Evaluate(Input{
		Principal: admin,
		Tool:      writeTool(),
		Arguments: map[string]any{"tenant_id": "t_demo", "risk": "read"},
	})
	if got.Outcome != OutcomeRequireApproval || got.Reason != ReasonApprovalRequired {
		t.Fatalf("arguments changed trusted write risk: got %s/%s, want REQUIRE_APPROVAL/%s", got.Outcome, got.Reason, ReasonApprovalRequired)
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	in := Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}}
	want := Decision{Outcome: OutcomeAllow, Reason: ReasonAllowed, TenantID: "t_demo", TenantField: "tenant_id"}
	for i := 0; i < 1000; i++ {
		if got := e.Evaluate(in); got != want {
			t.Fatalf("evaluation %d = %+v, want %+v", i, got, want)
		}
	}
}

func TestEvaluateIsConcurrentSafe(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	support := principalFor(t, "support_bot", 2)

	tests := []struct {
		input Input
		want  Decision
	}{
		{
			input: Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}},
			want:  Decision{Outcome: OutcomeAllow, Reason: ReasonAllowed, TenantID: "t_demo", TenantField: "tenant_id"},
		},
		{
			input: Input{Principal: support, Tool: writeTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			want:  Decision{Outcome: OutcomeRequireApproval, Reason: ReasonApprovalRequired, TenantID: "t_other", TenantField: "tenant_id"},
		},
		{
			input: Input{Principal: reader, Tool: writeTool(), Arguments: map[string]any{"tenant_id": "t_other"}},
			want:  Decision{Outcome: OutcomeDeny, Reason: ReasonTenantNotAllowed, TenantField: "tenant_id"},
		},
	}

	const workers = 16
	const iterations = 200
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				tc := tests[(worker+i)%len(tests)]
				if got := e.Evaluate(tc.input); got != tc.want {
					t.Errorf("worker %d iteration %d: got %+v, want %+v", worker, i, got, tc.want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestDecisionMutationDoesNotAffectEngine(t *testing.T) {
	e := testEngine(t)
	reader := principalFor(t, "reader_bot", 1)
	in := Input{Principal: reader, Tool: readTool(), Arguments: map[string]any{"tenant_id": "t_demo"}}

	first := e.Evaluate(in)
	first.Outcome = OutcomeDeny
	first.Reason = ReasonTenantNotAllowed

	second := e.Evaluate(in)
	if second.Outcome != OutcomeAllow || second.Reason != ReasonAllowed {
		t.Fatalf("mutating a Decision changed the engine: got %+v", second)
	}
}
