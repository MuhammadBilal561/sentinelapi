package executor

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// TestExampleRegistryExecutorIDsHaveMocks checks the shipped registry and the
// mock registry agree, so the example configuration names only executors that
// actually exist and the mocks stay tied to the example tools.
func TestExampleRegistryExecutorIDsHaveMocks(t *testing.T) {
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	path := filepath.Join(filepath.Dir(here), "..", "..", "examples", "config", "tools.json")

	reg, err := registry.Load(path)
	if err != nil {
		t.Fatalf("cannot load the example registry: %v", err)
	}
	mocks, err := NewMockRegistry()
	if err != nil {
		t.Fatalf("NewMockRegistry() error = %v", err)
	}

	for _, name := range reg.Names() {
		info, ok := reg.Tool(name)
		if !ok {
			t.Fatalf("registry lists %q but does not return it", name)
		}
		if !mocks.Has(info.Executor) {
			t.Errorf("tool %s uses executor %q, which has no mock implementation", name, info.Executor)
		}
	}
	for _, id := range []string{MockOrdersID, MockPaymentsID, MockAccountsID} {
		if !mocks.Has(id) {
			t.Errorf("mock registry has no executor named %q", id)
		}
	}
}

// TestExecutorAndRegistryIDGrammarAgree compares representative IDs so the
// executor's copied grammar cannot drift from the tool-name grammar without a
// test failing. Production code does not share a package or dependency.
func TestExecutorAndRegistryIDGrammarAgree(t *testing.T) {
	ids := []string{
		"a",
		"orders.lookup",
		"a1.b_2.c",
		strings.Repeat("a", MaxIDLen),
		"",
		"A",
		"1a",
		"a..b",
		".a",
		"a.",
		"a-b",
		"a b",
		"a/b",
		"a.b!",
		"é",
		strings.Repeat("a", MaxIDLen+1),
	}
	for _, id := range ids {
		if got, want := validID(id), registry.ValidToolName(id); got != want {
			t.Errorf("validID(%q) = %v, registry.ValidToolName(%q) = %v", id, got, id, want)
		}
	}
}
