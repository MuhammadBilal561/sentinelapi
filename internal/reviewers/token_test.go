package reviewers

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

func fixedRandom(n int) *bytes.Reader {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*19 + 7)
	}
	return bytes.NewReader(b)
}

func TestGenerateKeyProducesADistinctReviewerToken(t *testing.T) {
	key, err := GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key.Token, TokenPrefix) || strings.HasPrefix(key.Token, authn.TokenPrefix) {
		t.Fatalf("token = %q", key.Token)
	}
	if strings.Contains(key.Token, authn.TokenPrefix) {
		t.Fatalf("reviewer token contains the agent prefix: %q", key.Token)
	}
	if key.ID == "" || key.Hash == ([authn.HashLen]byte{}) {
		t.Fatalf("incomplete key: %+v", key)
	}
	entry := KeyEntry{ReviewerID: "reviewer_one", KeyID: key.ID, Hash: key.Hash}
	authenticator, err := New([]KeyEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := authenticator.Authenticate(key.Token)
	if err != nil || principal.ReviewerID() != "reviewer_one" {
		t.Fatalf("Authenticate = %q, %v", principal.ReviewerID(), err)
	}
}

func TestAgentTokenCannotAuthenticateAsReviewer(t *testing.T) {
	agentKey, err := authn.GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	reviewerKey, err := GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	reviewerAuth, err := New([]KeyEntry{{ReviewerID: "reviewer_one", KeyID: reviewerKey.ID, Hash: reviewerKey.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reviewerAuth.Authenticate(agentKey.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("agent token error = %v, want ErrUnauthenticated", err)
	}
	agentAuth, err := authn.New([]authn.KeyEntry{{AgentID: "support_bot", KeyID: agentKey.ID, Hash: agentKey.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentAuth.Authenticate(reviewerKey.Token); !errors.Is(err, authn.ErrUnauthenticated) {
		t.Fatalf("reviewer token error = %v, want agent ErrUnauthenticated", err)
	}
}

func TestAuthenticatorRejectsInvalidAndUnknownCredentials(t *testing.T) {
	key, err := GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := New([]KeyEntry{{ReviewerID: "reviewer_one", KeyID: key.ID, Hash: key.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"empty":        "",
		"agent shape":  "sapi_aaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"bad prefix":   "bad_" + key.Token,
		"no dot":       TokenPrefix + key.ID,
		"bad key":      TokenPrefix + "SHORT.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"bad secret":   TokenPrefix + key.ID + ".short",
		"wrong secret": TokenPrefix + key.ID + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"too long":     TokenPrefix + key.ID + "." + strings.Repeat("A", authn.SecretLen+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := authenticator.Authenticate(token); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("Authenticate error = %v, want ErrUnauthenticated", err)
			}
		})
	}
	var nilAuth *Authenticator
	if _, err := nilAuth.Authenticate(key.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("nil authenticator error = %v", err)
	}
}

func TestNewRejectsDuplicateReviewerKeyMaterial(t *testing.T) {
	key, err := GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New([]KeyEntry{
		{ReviewerID: "reviewer_one", KeyID: key.ID, Hash: key.Hash},
		{ReviewerID: "reviewer_two", KeyID: key.ID, Hash: key.Hash},
	}); err == nil {
		t.Fatal("duplicate key ID was accepted")
	}
	other, err := GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x42}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New([]KeyEntry{
		{ReviewerID: "reviewer_one", KeyID: key.ID, Hash: key.Hash},
		{ReviewerID: "reviewer_two", KeyID: other.ID, Hash: key.Hash},
	}); err == nil {
		t.Fatal("duplicate credential hash was accepted")
	}
}
