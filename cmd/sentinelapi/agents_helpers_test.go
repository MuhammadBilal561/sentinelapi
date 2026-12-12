package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

// The startup tests use two agents whose keys come from fixed bytes, so tokens
// can be recomputed anywhere without sharing state. They exist only in the
// test binary and in temporary files.
const (
	testReaderAgent  = "reader_bot"  // orders.lookup only
	testSupportAgent = "support_bot" // orders.lookup and payments.refund
)

func testKey(i int) authn.Key {
	raw := make([]byte, 64)
	for j := range raw {
		raw[j] = byte(i*47 + j*9 + 1)
	}
	k, err := authn.GenerateKey(bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	return k
}

// testToken returns the token of a test agent.
func testToken(agent string) string {
	switch agent {
	case testReaderAgent:
		return testKey(1).Token
	case testSupportAgent:
		return testKey(2).Token
	}
	panic("unknown test agent " + agent)
}

// testAgentsJSON returns a valid agent configuration for the example registry.
func testAgentsJSON() []byte {
	type key struct {
		KeyID string `json:"key_id"`
		Hash  string `json:"hash"`
	}
	type agent struct {
		AgentID string   `json:"agent_id"`
		Keys    []key    `json:"keys"`
		Tools   []string `json:"tools"`
	}
	r, s := testKey(1), testKey(2)
	b, err := json.Marshal(map[string]any{
		"agents_version": 1,
		"agents": []agent{
			{testReaderAgent, []key{{r.ID, authn.FormatHash(r.Hash)}}, []string{"orders.lookup"}},
			{testSupportAgent, []key{{s.ID, authn.FormatHash(s.Hash)}}, []string{"orders.lookup", "payments.refund"}},
		},
	})
	if err != nil {
		panic(err)
	}
	return b
}

// writeAgents writes content to a new temporary file and returns its path.
func writeAgents(t testing.TB, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agents.json")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// validAgentsPath writes the standard test agent configuration.
func validAgentsPath(t testing.TB) string {
	t.Helper()
	return writeAgents(t, testAgentsJSON())
}

// exampleAgentsPath is the shipped example agent configuration.
func exampleAgentsPath() string {
	return filepath.Join(repoRoot(), "examples", "config", "agents.example.json")
}

// hashText returns the stored text form of a key's hash.
func hashText(k authn.Key) string { return authn.FormatHash(k.Hash) }
