package agents

import (
	"errors"
	"testing"
)

// FuzzParseAgents feeds arbitrary bytes to the loader. It must never panic, a
// refusal must be a *LoadError with a nil Directory, and an accepted document
// must satisfy the loader's own limits.
func FuzzParseAgents(f *testing.F) {
	k := genKey(f, 1)
	f.Add(docOf(f, agentFor("reader_bot", k, "orders.lookup")))
	f.Add([]byte(`{"agents_version":1,"agents":[]}`))
	f.Add([]byte(`{"agents_version":1,"agents":[{"agent_id":"abc","keys":[],"tools":[]}]}`))
	f.Add([]byte("\xEF\xBB\xBF{}"))
	known := anyOf("orders.lookup", "payments.refund")
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data, known)
		if err != nil {
			var le *LoadError
			if d != nil || !errors.As(err, &le) {
				t.Fatalf("bad refusal: %T %v", err, err)
			}
			return
		}
		if d.Agents() < 1 || d.Agents() > MaxAgents || d.Keys() < d.Agents() || d.Keys() > MaxAgents*MaxKeysPerAgent {
			t.Fatalf("accepted counts out of range: %d agents, %d keys", d.Agents(), d.Keys())
		}
		if d.Authenticator().Len() != d.Keys() || d.Authorizer().Agents() != d.Agents() {
			t.Fatal("the two halves disagree about what was loaded")
		}
	})
}
