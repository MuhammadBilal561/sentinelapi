package policy

import (
	"os"
	"testing"
)

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(minimalPolicy))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"policy_version":2,"tool_tenant_fields":[],"agents":[]}`))
	f.Add([]byte(`{"policy_version":1,"policy_version":1,"tool_tenant_fields":[],"agents":[]}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))
	if data, err := os.ReadFile(repoFile(f, "examples", "config", "policy.example.json")); err == nil {
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := Parse(data, anyOf("orders.lookup", "payments.refund", "accounts.close"))
		if err != nil {
			if e != nil {
				t.Fatalf("Parse returned both an engine and an error")
			}
			if _, ok := AsLoadError(err); !ok {
				t.Fatalf("Parse returned an unclassified error: %v", err)
			}
			return
		}
		if e == nil {
			t.Fatal("Parse returned a nil engine and nil error")
		}
		if e.Version() != SupportedVersion {
			t.Fatalf("Version() = %d, want %d", e.Version(), SupportedVersion)
		}
		if n := e.Agents(); n < 1 || n > MaxAgents {
			t.Fatalf("Agents() = %d, want 1..%d", n, MaxAgents)
		}
		if n := e.ToolMappings(); n < 1 || n > MaxToolMappings {
			t.Fatalf("ToolMappings() = %d, want 1..%d", n, MaxToolMappings)
		}
		got := e.Evaluate(Input{})
		if got.Outcome != OutcomeDeny || got.Reason != ReasonInvalidPrincipal {
			t.Fatalf("zero input decision = %+v, want DENY/%s", got, ReasonInvalidPrincipal)
		}
	})
}
