package reviewers

import (
	"errors"
	"testing"
)

func reviewerPrincipal(t *testing.T, reviewerID string) Principal {
	t.Helper()
	key, err := GenerateKey(fixedRandom(64))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := New([]KeyEntry{{ReviewerID: reviewerID, KeyID: key.ID, Hash: key.Hash}})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := authenticator.Authenticate(key.Token)
	if err != nil {
		t.Fatal(err)
	}
	return principal
}

func TestAuthorizerEnforcesBothAgentAndToolScope(t *testing.T) {
	principal := reviewerPrincipal(t, "reviewer_one")
	authorizer, err := NewAuthorizer(map[string]Scope{
		"reviewer_one": {Agents: []string{"support_bot"}, Tools: []string{"payments.refund"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizer.Authorize(principal, "support_bot", "payments.refund"); err != nil {
		t.Fatalf("in-scope access denied: %v", err)
	}
	for name, ids := range map[string][2]string{
		"other agent": {"reader_bot", "payments.refund"},
		"other tool":  {"support_bot", "orders.lookup"},
		"both":        {"reader_bot", "orders.lookup"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := authorizer.Authorize(principal, ids[0], ids[1]); !errors.Is(err, ErrDenied) {
				t.Fatalf("Authorize error = %v, want ErrDenied", err)
			}
		})
	}
}

func TestAuthorizerFailsClosed(t *testing.T) {
	principal := reviewerPrincipal(t, "reviewer_one")
	for name, authorizer := range map[string]*Authorizer{"nil": nil, "empty": {grants: map[string]scopeSet{}}} {
		if err := authorizer.Authorize(principal, "support_bot", "payments.refund"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s authorizer: %v", name, err)
		}
	}
	valid, err := NewAuthorizer(map[string]Scope{"reviewer_two": {Agents: []string{"support_bot"}, Tools: []string{"payments.refund"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := valid.Authorize(Principal{}, "support_bot", "payments.refund"); !errors.Is(err, ErrDenied) {
		t.Fatalf("zero principal: %v", err)
	}
}

func TestNewAuthorizerRejectsInvalidScopes(t *testing.T) {
	cases := map[string]map[string]Scope{
		"empty agents": {"reviewer_one": {Tools: []string{"payments.refund"}}},
		"empty tools":  {"reviewer_one": {Agents: []string{"support_bot"}}},
		"bad reviewer": {"Bad Reviewer": {Agents: []string{"support_bot"}, Tools: []string{"payments.refund"}}},
		"bad agent":    {"reviewer_one": {Agents: []string{"Bad Agent"}, Tools: []string{"payments.refund"}}},
		"bad tool":     {"reviewer_one": {Agents: []string{"support_bot"}, Tools: []string{"Bad Tool"}}},
		"dup agent":    {"reviewer_one": {Agents: []string{"support_bot", "support_bot"}, Tools: []string{"payments.refund"}}},
		"dup tool":     {"reviewer_one": {Agents: []string{"support_bot"}, Tools: []string{"payments.refund", "payments.refund"}}},
	}
	for name, grants := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewAuthorizer(grants); err == nil {
				t.Fatal("invalid scope was accepted")
			}
		})
	}
}
