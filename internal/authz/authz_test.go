package authz

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

// principals builds real authenticated Principals. The only way to get one is
// to authenticate, so the tests use the same path as production code.
func principals(t testing.TB, agents ...string) map[string]authn.Principal {
	t.Helper()
	var entries []authn.KeyEntry
	tokens := map[string]string{}
	for i, agent := range agents {
		raw := make([]byte, 256)
		for j := range raw {
			raw[j] = byte(i*31 + j*3 + 1)
		}
		k, err := authn.GenerateKey(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, authn.KeyEntry{AgentID: agent, KeyID: k.ID, Hash: k.Hash})
		tokens[agent] = k.Token
	}
	a, err := authn.New(entries)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]authn.Principal{}
	for agent, tok := range tokens {
		p, err := a.Authenticate(tok)
		if err != nil {
			t.Fatal(err)
		}
		out[agent] = p
	}
	return out
}

func TestAuthorizeAllowsOnlyExactGrants(t *testing.T) {
	ps := principals(t, "support_bot", "reader_bot")
	a, err := New(map[string][]string{
		"support_bot": {"orders.lookup", "payments.refund"},
		"reader_bot":  {"orders.lookup"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		agent, tool string
		want        bool
	}{
		{"support_bot", "orders.lookup", true},
		{"support_bot", "payments.refund", true},
		{"reader_bot", "orders.lookup", true},
		{"reader_bot", "payments.refund", false}, // another agent's grant
		{"support_bot", "accounts.close", false}, // never granted
		{"support_bot", "Orders.lookup", false},  // case-sensitive
		{"support_bot", "orders.looku", false},   // prefix of a grant
		{"support_bot", "orders.lookup.x", false},
		{"support_bot", "orders", false},
		{"support_bot", "orders.*", false}, // no wildcards
		{"support_bot", "*", false},
		{"support_bot", " orders.lookup", false},
		{"support_bot", "orders.lookup\n", false},
		{"support_bot", "", false},
		{"support_bot", "no.such.tool", false},
	} {
		err := a.Authorize(ps[tc.agent], tc.tool)
		if (err == nil) != tc.want {
			t.Errorf("Authorize(%s, %q) = %v, want allowed=%v", tc.agent, tc.tool, err, tc.want)
		}
		if err != nil && err != ErrDenied {
			t.Errorf("Authorize(%s, %q): error %v is not exactly ErrDenied", tc.agent, tc.tool, err)
		}
	}
}

func TestUnknownAndZeroPrincipalsAreDenied(t *testing.T) {
	ps := principals(t, "stranger_bot")
	a, err := New(map[string][]string{"support_bot": {"orders.lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	// Authenticated, but the agent has no grant list at all.
	if err := a.Authorize(ps["stranger_bot"], "orders.lookup"); !errors.Is(err, ErrDenied) {
		t.Errorf("agent without grants: %v", err)
	}
	// The zero Principal is not an identity.
	var zero authn.Principal
	if err := a.Authorize(zero, "orders.lookup"); !errors.Is(err, ErrDenied) {
		t.Errorf("zero principal: %v", err)
	}
}

func TestNilAndEmptyAuthorizersDenyEverything(t *testing.T) {
	ps := principals(t, "support_bot")
	var nilAuthz *Authorizer
	var zero Authorizer
	empty, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]*Authorizer{"nil": nilAuthz, "zero": &zero, "empty": empty} {
		if err := a.Authorize(ps["support_bot"], "orders.lookup"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
		if a.Agents() != 0 {
			t.Errorf("%s: Agents = %d", name, a.Agents())
		}
	}
}

func TestAnAgentWithAnEmptyListCanUseNothing(t *testing.T) {
	ps := principals(t, "idle_bot")
	a, err := New(map[string][]string{"idle_bot": {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Authorize(ps["idle_bot"], "orders.lookup"); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}

func TestNewRejectsBadGrants(t *testing.T) {
	for name, g := range map[string]map[string][]string{
		"invalid agent":   {"Bad Agent": {"a.b"}},
		"empty agent":     {"": {"a.b"}},
		"empty tool":      {"support_bot": {""}},
		"duplicate tool":  {"support_bot": {"a.b", "a.b"}},
		"mixed good, bad": {"support_bot": {"a.b"}, "x": {"a.b"}},
	} {
		if a, err := New(g); err == nil || a != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNewCopiesItsInput(t *testing.T) {
	ps := principals(t, "support_bot")
	tools := []string{"orders.lookup"}
	grants := map[string][]string{"support_bot": tools}
	a, err := New(grants)
	if err != nil {
		t.Fatal(err)
	}
	tools[0] = "accounts.close"
	grants["support_bot"] = []string{"accounts.close"}
	if err := a.Authorize(ps["support_bot"], "accounts.close"); err == nil {
		t.Error("a later change to the input widened a grant")
	}
	if err := a.Authorize(ps["support_bot"], "orders.lookup"); err != nil {
		t.Errorf("a later change to the input removed a grant: %v", err)
	}
}

func TestConcurrentAuthorization(t *testing.T) {
	ps := principals(t, "support_bot")
	a, err := New(map[string][]string{"support_bot": {"orders.lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if a.Authorize(ps["support_bot"], "orders.lookup") != nil || a.Authorize(ps["support_bot"], "x.y") == nil {
					t.Error("unexpected result")
					return
				}
			}
		}()
	}
	wg.Wait()
}
