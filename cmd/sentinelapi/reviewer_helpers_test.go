package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

const testReviewer = "reviewer_one"

func testReviewerKey(i int) reviewers.Key {
	raw := make([]byte, 64)
	for j := range raw {
		raw[j] = byte(i*53 + j*7 + 11)
	}
	key, err := reviewers.GenerateKey(bytes.NewReader(raw))
	if err != nil {
		panic(err)
	}
	return key
}

func testReviewerToken() string { return testReviewerKey(1).Token }

func testReviewerHash() string { return authn.FormatHash(testReviewerKey(1).Hash) }

func testReviewersJSON() []byte {
	type key struct {
		KeyID string `json:"key_id"`
		Hash  string `json:"hash"`
	}
	type reviewer struct {
		ReviewerID    string   `json:"reviewer_id"`
		Keys          []key    `json:"keys"`
		AllowedAgents []string `json:"allowed_agents"`
		AllowedTools  []string `json:"allowed_tools"`
	}
	k := testReviewerKey(1)
	b, err := json.Marshal(map[string]any{
		"reviewers_version": 1,
		"reviewers": []reviewer{{
			ReviewerID:    testReviewer,
			Keys:          []key{{k.ID, authn.FormatHash(k.Hash)}},
			AllowedAgents: []string{testReaderAgent, testSupportAgent},
			AllowedTools:  []string{"orders.lookup", "payments.refund"},
		}},
	})
	if err != nil {
		panic(err)
	}
	return b
}

func writeReviewers(t testing.TB, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "reviewers.json")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validReviewersPath(t testing.TB) string {
	t.Helper()
	return writeReviewers(t, testReviewersJSON())
}

func exampleReviewersPath() string {
	return filepath.Join(repoRoot(), "examples", "config", "reviewers.example.json")
}
