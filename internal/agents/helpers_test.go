package agents

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// repoFile returns the absolute path of a file in the repository, located from
// this source file so the tests do not depend on the working directory.
func repoFile(t testing.TB, elem ...string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	return filepath.Join(append([]string{filepath.Dir(file), "..", ".."}, elem...)...)
}

// exampleTools returns a lookup for the tools of the shipped example registry.
func exampleTools(t testing.TB) func(string) bool {
	t.Helper()
	reg, err := registry.Load(repoFile(t, "examples", "config", "tools.json"))
	if err != nil {
		t.Fatalf("example registry: %v", err)
	}
	return reg.Has
}

// anyOf returns a tool lookup that knows exactly the given names.
func anyOf(names ...string) func(string) bool {
	return func(s string) bool {
		for _, n := range names {
			if n == s {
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

type keyDoc struct {
	KeyID string `json:"key_id"`
	Hash  string `json:"hash"`
}

type agentDoc struct {
	AgentID string   `json:"agent_id"`
	Keys    []keyDoc `json:"keys"`
	Tools   []string `json:"tools"`
}

func agentFor(id string, k authn.Key, tools ...string) agentDoc {
	return agentDoc{AgentID: id, Keys: []keyDoc{{KeyID: k.ID, Hash: authn.FormatHash(k.Hash)}}, Tools: tools}
}

func docOf(t testing.TB, agents ...agentDoc) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"agents_version": 1, "agents": agents})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
