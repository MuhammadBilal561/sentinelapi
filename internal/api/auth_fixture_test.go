package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
)

// Test agents. Their keys come from fixed bytes, not from crypto/rand, so the
// tests are repeatable; the tokens exist only in this test binary.
const (
	agentTester  = "tester_bot"  // broad grants, used by the M1/M2 tests
	agentReader  = "reader_bot"  // orders.lookup only
	agentSupport = "support_bot" // orders.lookup and payments.refund
	agentNoGrant = "nogrant_bot" // authenticates, but has no permissions at all
)

// testerExtraNames are tool names the M1/M2 tests send that are NOT in the
// registry. tester_bot is granted them on purpose, so those older tests keep
// reaching the registry lookup (the defense-in-depth 404) instead of being
// answered with 403 first. No real configuration can look like this: the loader
// refuses a grant for an unregistered tool.
var testerExtraNames = []string{
	"orders.refund", "orders", "orders.lookup.v2", "payments", "x", "a.b.c", "accounts.delete",
	"zzz.one", "orders.lookups", "payments.refunds", "a.b.c.d.e", "nope.nope", "no.such", "canary5521secret",
}

type authFixture struct {
	authenticator *authn.Authenticator
	authorizer    *authz.Authorizer
	tokens        map[string]string // agent ID -> token
}

var (
	authOnce sync.Once
	authFix  *authFixture
)

func testAuth() *authFixture {
	authOnce.Do(func() {
		agents := []string{agentTester, agentReader, agentSupport, agentNoGrant}
		var entries []authn.KeyEntry
		tokens := map[string]string{}
		for i, agent := range agents {
			raw := make([]byte, 64)
			for j := range raw {
				raw[j] = byte(i*61 + j*11 + 3)
			}
			k, err := authn.GenerateKey(bytes.NewReader(raw))
			if err != nil {
				panic("test keys: " + err.Error())
			}
			entries = append(entries, authn.KeyEntry{AgentID: agent, KeyID: k.ID, Hash: k.Hash})
			tokens[agent] = k.Token
		}
		a, err := authn.New(entries)
		if err != nil {
			panic("test authenticator: " + err.Error())
		}
		z, err := authz.New(map[string][]string{
			agentTester: append([]string{
				"orders.lookup", "payments.refund", "accounts.close", "a", "a.b",
			}, testerExtraNames...),
			agentReader:  {"orders.lookup"},
			agentSupport: {"orders.lookup", "payments.refund"},
			// agentNoGrant deliberately has no entry.
		})
		if err != nil {
			panic("test authorizer: " + err.Error())
		}
		authFix = &authFixture{authenticator: a, authorizer: z, tokens: tokens}
	})
	return authFix
}

// tokenFor returns the test token of an agent.
func tokenFor(agent string) string { return testAuth().tokens[agent] }

// bearer returns an Authorization header value for the agent.
func bearer(agent string) string { return "Bearer " + tokenFor(agent) }

// withAuth fills the authentication and authorization halves of Options.
func withAuth(o Options) Options {
	o.Authenticator = testAuth().authenticator
	o.Authorizer = testAuth().authorizer
	return o
}

// postRequest sends a POST with exactly the given headers, so a test can omit
// or damage the Authorization header. A nil header map sends none.
func postRequest(h http.Handler, path string, header http.Header, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// asAgent builds JSON request headers authenticated as agent.
func asAgent(agent string) http.Header {
	return http.Header{"Content-Type": {"application/json"}, "Authorization": {bearer(agent)}}
}
