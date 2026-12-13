package reviewers

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

func reviewerEntry(reviewerID string, key Key, agentList, toolList []string) string {
	agents := make([]string, len(agentList))
	for i, agent := range agentList {
		agents[i] = fmt.Sprintf("%q", agent)
	}
	tools := make([]string, len(toolList))
	for i, tool := range toolList {
		tools[i] = fmt.Sprintf("%q", tool)
	}
	return fmt.Sprintf(`{"reviewer_id":%q,"keys":[{"key_id":%q,"hash":%q}],"allowed_agents":[%s],"allowed_tools":[%s]}`,
		reviewerID, key.ID, authn.FormatHash(key.Hash), strings.Join(agents, ","), strings.Join(tools, ","))
}

func reviewerDoc(entries ...string) []byte {
	return []byte(fmt.Sprintf(`{"reviewers_version":1,"reviewers":[%s]}`, strings.Join(entries, ",")))
}

func readerKey(t *testing.T, seed int) Key {
	t.Helper()
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(seed*37 + i*11 + 3)
	}
	key, err := GenerateKey(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func exists(set ...string) func(string) bool {
	m := map[string]bool{}
	for _, s := range set {
		m[s] = true
	}
	return func(s string) bool { return m[s] }
}

func TestParseValidReviewerConfiguration(t *testing.T) {
	key := readerKey(t, 1)
	data := reviewerDoc(reviewerEntry("reviewer_one", key, []string{"support_bot"}, []string{"payments.refund"}))
	dir, err := Parse(data, exists("support_bot"), exists("payments.refund"))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Reviewers() != 1 || dir.Keys() != 1 {
		t.Fatalf("counts = %d reviewers, %d keys", dir.Reviewers(), dir.Keys())
	}
	hashes := dir.KeyHashes()
	if len(hashes) != 1 || hashes[0] != key.Hash {
		t.Fatalf("key hashes = %v", hashes)
	}
	hashes[0] = [authn.HashLen]byte{0xff}
	if again := dir.KeyHashes(); again[0] != key.Hash {
		t.Fatal("KeyHashes aliased stored hashes")
	}
	principal, err := dir.Authenticator().Authenticate(key.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Authorizer().Authorize(principal, "support_bot", "payments.refund"); err != nil {
		t.Fatal(err)
	}
	if err := dir.Authorizer().Authorize(principal, "support_bot", "orders.lookup"); err == nil {
		t.Fatal("out-of-scope tool was allowed")
	}
}

func TestLoadValidReviewerFile(t *testing.T) {
	key := readerKey(t, 1)
	path := filepath.Join(t.TempDir(), "reviewers.json")
	if err := os.WriteFile(path, reviewerDoc(reviewerEntry("reviewer_one", key, []string{"support_bot"}, []string{"payments.refund"})), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, exists("support_bot"), exists("payments.refund")); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsInvalidReviewerConfigurations(t *testing.T) {
	k1, k2 := readerKey(t, 1), readerKey(t, 2)
	valid := reviewerEntry("reviewer_one", k1, []string{"support_bot"}, []string{"payments.refund"})
	otherID := reviewerEntry("reviewer_two", k2, []string{"support_bot"}, []string{"payments.refund"})
	dupReviewer := reviewerEntry("reviewer_one", k2, []string{"support_bot"}, []string{"payments.refund"})
	dupKeyID := reviewerEntry("reviewer_two", Key{ID: k1.ID, Hash: k2.Hash}, []string{"support_bot"}, []string{"payments.refund"})
	dupHash := reviewerEntry("reviewer_two", Key{ID: k2.ID, Hash: k1.Hash}, []string{"support_bot"}, []string{"payments.refund"})
	cases := map[string]struct {
		data  []byte
		agent func(string) bool
		tool  func(string) bool
	}{
		"malformed JSON":     {[]byte(`{"reviewers_version":1,`), exists("support_bot"), exists("payments.refund")},
		"wrong version":      {[]byte(fmt.Sprintf(`{"reviewers_version":2,"reviewers":[%s]}`, valid)), exists("support_bot"), exists("payments.refund")},
		"no reviewers":       {[]byte(`{"reviewers_version":1,"reviewers":[]}`), exists("support_bot"), exists("payments.refund")},
		"unknown field":      {[]byte(strings.Replace(string(reviewerDoc(valid)), `"reviewers":[`, `"extra":1,"reviewers":[`, 1)), exists("support_bot"), exists("payments.refund")},
		"duplicate reviewer": {reviewerDoc(valid, dupReviewer), exists("support_bot"), exists("payments.refund")},
		"duplicate key ID":   {reviewerDoc(valid, dupKeyID), exists("support_bot"), exists("payments.refund")},
		"duplicate hash":     {reviewerDoc(valid, dupHash), exists("support_bot"), exists("payments.refund")},
		"unknown agent":      {reviewerDoc(valid), exists(), exists("payments.refund")},
		"unknown tool":       {reviewerDoc(valid), exists("support_bot"), exists()},
		"empty agents":       {reviewerDoc(reviewerEntry("reviewer_one", k1, nil, []string{"payments.refund"})), exists("support_bot"), exists("payments.refund")},
		"empty tools":        {reviewerDoc(reviewerEntry("reviewer_one", k1, []string{"support_bot"}, nil)), exists("support_bot"), exists("payments.refund")},
		"no agent callback":  {reviewerDoc(valid), nil, exists("payments.refund")},
		"no tool callback":   {reviewerDoc(valid), exists("support_bot"), nil},
		"bad reviewer ID":    {reviewerDoc(reviewerEntry("Bad Reviewer", k1, []string{"support_bot"}, []string{"payments.refund"})), exists("support_bot"), exists("payments.refund")},
		"bad agent ID":       {reviewerDoc(reviewerEntry("reviewer_one", k1, []string{"Bad Agent"}, []string{"payments.refund"})), exists("support_bot"), exists("payments.refund")},
		"bad tool name":      {reviewerDoc(reviewerEntry("reviewer_one", k1, []string{"support_bot"}, []string{"Bad Tool"})), exists("support_bot"), exists("payments.refund")},
	}
	_ = otherID
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(tc.data, tc.agent, tc.tool); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}
