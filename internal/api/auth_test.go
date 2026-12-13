package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
)

// ---------------------------------------------------------------------------
// Authentication: one generic 401 for every failure

// unauthenticatedHeaders lists ways to fail authentication. Every one of them
// must produce the same response.
func unauthenticatedHeaders(t *testing.T) map[string]http.Header {
	t.Helper()
	good := tokenFor(agentSupport)
	secret := strings.SplitN(good, ".", 2)[1]
	otherSecret := strings.SplitN(tokenFor(agentReader), ".", 2)[1]
	json := "application/json"
	mk := func(auth ...string) http.Header {
		h := http.Header{"Content-Type": {json}}
		h["Authorization"] = auth
		return h
	}
	return map[string]http.Header{
		"no Authorization header":      {"Content-Type": {json}},
		"empty value":                  mk(""),
		"scheme only":                  mk("Bearer"),
		"scheme and space only":        mk("Bearer "),
		"Basic scheme":                 mk("Basic " + good),
		"no scheme":                    mk(good),
		"wrong prefix":                 mk("Bearer sapx" + good[4:]),
		"garbage token":                mk("Bearer not-a-token"),
		"unknown key id":               mk("Bearer sapi_unknownkey1234567." + secret),
		"right key id, wrong secret":   mk("Bearer " + good[:strings.Index(good, ".")+1] + otherSecret),
		"last character changed":       mk("Bearer " + good[:len(good)-1] + "A"),
		"truncated token":              mk("Bearer " + good[:len(good)-5]),
		"two spaces":                   mk("Bearer  " + good),
		"trailing space":               mk("Bearer " + good + " "),
		"two Authorization headers":    mk("Bearer "+good, "Bearer "+good),
		"valid and invalid together":   mk("Bearer "+good, "Bearer nope"),
		"oversized token":              mk("Bearer " + strings.Repeat("a", 5000)),
		"token in a cookie only":       {"Content-Type": {json}, "Cookie": {"token=" + good}},
		"token in X-Api-Key only":      {"Content-Type": {json}, "X-Api-Key": {good}},
		"token in Proxy-Authorization": {"Content-Type": {json}, "Proxy-Authorization": {"Bearer " + good}},
		"agent named by X-Agent-ID":    {"Content-Type": {json}, "X-Agent-Id": {agentSupport}},
	}
}

func TestEveryAuthenticationFailureGivesTheSameResponse(t *testing.T) {
	h := newToolHandler()
	const body = validEval
	var first errorBody
	firstName := ""
	for name, header := range unauthenticatedHeaders(t) {
		for _, path := range bothEndpoints {
			rec := postRequest(h, path, header, call(path, "orders.lookup", lookupArgs))
			expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
			if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("%s: WWW-Authenticate = %q, want exactly Bearer", name, got)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: a 401 must not be cacheable", name)
			}
			eb := decodeError(t, rec)
			if eb.Error.Field != "" {
				t.Errorf("%s: a 401 must not name a field", name)
			}
			eb.RequestID = ""
			if firstName == "" {
				first, firstName = eb, name
			} else if eb != first {
				t.Errorf("%s differs from %s: %+v vs %+v", name, firstName, eb, first)
			}
		}
	}
	_ = body
}

func TestAuthenticationAcceptsBearerCaseInsensitively(t *testing.T) {
	h := newToolHandler()
	tok := tokenFor(agentSupport)
	for _, scheme := range []string{"Bearer", "bearer", "BEARER", "bEaReR"} {
		header := http.Header{"Content-Type": {"application/json"}, "Authorization": {scheme + " " + tok}}
		expectError(t, postRequest(h, evaluatePath, header, validEval), http.StatusServiceUnavailable, CodeServiceUnavailable, "")
	}
}

func TestAnAuthenticatedRequestIsGovernanceUnavailableOnBothEndpoints(t *testing.T) {
	h := newToolHandler()
	for _, path := range bothEndpoints {
		rec := postRequest(h, path, asAgent(agentSupport), call(path, "orders.lookup", lookupArgs))
		expectError(t, rec, http.StatusServiceUnavailable, CodeServiceUnavailable, "")
		if rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: WWW-Authenticate must only be sent with a 401", path)
		}
	}
}

// ---------------------------------------------------------------------------
// Unauthenticated requests are refused before the body is read

// tripwire is a request body that fails the test if anything reads it.
type tripwire struct {
	t    *testing.T
	read int
}

func (b *tripwire) Read(p []byte) (int, error) {
	b.read++
	b.t.Errorf("the handler read the body of an unauthenticated request")
	return 0, io.EOF
}
func (b *tripwire) Close() error { return nil }

func TestUnauthenticatedRequestsAreRefusedBeforeTheBodyIsRead(t *testing.T) {
	h := newToolHandler()
	for name, header := range unauthenticatedHeaders(t) {
		t.Run(name, func(t *testing.T) {
			body := &tripwire{t: t}
			req := httptest.NewRequest(http.MethodPost, evaluatePath, body)
			for k, vs := range header {
				for _, v := range vs {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
			if body.read != 0 {
				t.Fatalf("body was read %d time(s)", body.read)
			}
		})
	}
}

// Authentication also comes before every check that would otherwise answer
// first: media type, declared size, and an endless or oversized body. An
// anonymous caller learns nothing about the parser, and costs it nothing.
func TestAuthenticationComesBeforeEveryBodyRelatedCheck(t *testing.T) {
	h := newToolHandler()
	for name, tc := range map[string]struct {
		contentType string
		declared    int64
		endless     bool
	}{
		"wrong media type":    {"text/plain", 0, true},
		"no media type":       {"", 0, true},
		"declared 10 GiB":     {"application/json", 10 << 30, true},
		"endless JSON stream": {"application/json", 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			body := &countingReader{b: []byte(" "), left: -1}
			req := httptest.NewRequest(http.MethodPost, evaluatePath, body)
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.declared != 0 {
				req.ContentLength = tc.declared
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			// 401, not 415 or 413: the caller is refused before any of those checks run.
			expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
			if body.read != 0 {
				t.Fatalf("read %d bytes of an unauthenticated body", body.read)
			}
		})
	}
}

// The same holds on the wire, where the server, not the test, owns the body.
func TestUnauthenticatedHugeBodyOverARealConnectionIsNotConsumed(t *testing.T) {
	srv := httptest.NewServer(newToolHandler())
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	body := &atomicReader{left: 64 << 20}
	req, err := http.NewRequest(http.MethodPost, srv.URL+evaluatePath, io.NopCloser(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	}
	// A server may reset the connection instead of answering while a body is
	// still arriving; either way it must not have taken the whole 64 MiB.
	if n := body.read.Load(); n >= 64<<20 {
		t.Fatalf("the server consumed the entire %d byte unauthenticated body", n)
	}
}

// atomicReader serves left bytes of '{' and counts them. The HTTP client reads
// it from its own goroutine, so the count must be atomic.
type atomicReader struct {
	left int64
	read atomic.Int64
}

func (a *atomicReader) Read(p []byte) (int, error) {
	if a.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > a.left {
		n = a.left
	}
	for i := int64(0); i < n; i++ {
		p[i] = '{'
	}
	a.left -= n
	a.read.Add(n)
	return int(n), nil
}

// ---------------------------------------------------------------------------
// Authorization: per tool, deny by default, 403 before the registry or schema

func TestPermissionMatrix(t *testing.T) {
	h := newToolHandler()
	type row struct {
		agent, tool, args string
		status            int
		code              string
	}
	rows := []row{
		{agentReader, "orders.lookup", lookupArgs, 503, CodeServiceUnavailable},
		{agentReader, "payments.refund", refundArgs, 403, CodePermissionDenied},
		{agentReader, "accounts.close", closeArgs, 403, CodePermissionDenied},
		{agentSupport, "orders.lookup", lookupArgs, 503, CodeServiceUnavailable},
		{agentSupport, "payments.refund", refundArgs, 503, CodeServiceUnavailable},
		{agentSupport, "accounts.close", closeArgs, 403, CodePermissionDenied},
		{agentNoGrant, "orders.lookup", lookupArgs, 403, CodePermissionDenied},
		{agentNoGrant, "payments.refund", refundArgs, 403, CodePermissionDenied},
		{agentNoGrant, "accounts.close", closeArgs, 403, CodePermissionDenied},
		{agentTester, "accounts.close", closeArgs, 503, CodeServiceUnavailable},
	}
	for _, r := range rows {
		for _, path := range bothEndpoints {
			rec := postRequest(h, path, asAgent(r.agent), call(path, r.tool, r.args))
			field := ""
			if r.status == 403 {
				field = "tool_name"
			}
			t.Run(fmt.Sprintf("%s %s %s", r.agent, r.tool, path), func(t *testing.T) {
				expectError(t, rec, r.status, r.code, field)
			})
		}
	}
}

func TestPermissionIsExactAndCaseSensitive(t *testing.T) {
	h := newToolHandler()
	// reader_bot holds exactly "orders.lookup". These are valid tool names
	// (they pass the envelope), none of which it holds.
	for _, tool := range []string{"orders.look", "orders.lookup2", "orders.lookup.x", "orders", "order.lookup", "orders_lookup", "o"} {
		rec := postRequest(h, evaluatePath, asAgent(agentReader), call(evaluatePath, tool, lookupArgs))
		expectError(t, rec, http.StatusForbidden, CodePermissionDenied, "tool_name")
	}
	// Upper case is not a valid tool name at all: the envelope refuses it first.
	rec := postRequest(h, evaluatePath, asAgent(agentReader), call(evaluatePath, "Orders.lookup", lookupArgs))
	expectError(t, rec, http.StatusBadRequest, CodeInvalidRequest, "tool_name")
}

// A caller must not be able to tell a tool that does not exist from a tool it
// may not use.
func TestForbiddenAndNonexistentToolsLookIdentical(t *testing.T) {
	h := newToolHandler()
	var first errorBody
	for i, tool := range []string{"payments.refund", "accounts.close", "no.such.tool", "totally.made.up", "a"} {
		rec := postRequest(h, evaluatePath, asAgent(agentReader), call(evaluatePath, tool, `{}`))
		expectError(t, rec, http.StatusForbidden, CodePermissionDenied, "tool_name")
		eb := decodeError(t, rec)
		eb.RequestID = ""
		if i == 0 {
			first = eb
		} else if eb != first {
			t.Errorf("response for %s differs from the first: %+v vs %+v", tool, eb, first)
		}
	}
}

// Authorization is decided from the tool name alone. A forbidden tool never
// reveals schema information through a 400, valid arguments or not.
func TestAuthorizationComesBeforeSchemaValidation(t *testing.T) {
	h := newToolHandler()
	for _, args := range []string{`{}`, refundArgs, `{"amount_cents":"` + strings.Repeat("9", 40) + `"}`, `{"extra":1}`} {
		rec := postRequest(h, evaluatePath, asAgent(agentReader), call(evaluatePath, "payments.refund", args))
		expectError(t, rec, http.StatusForbidden, CodePermissionDenied, "tool_name")
	}
	// A permitted tool with invalid arguments is still a schema error.
	rec := postRequest(h, evaluatePath, asAgent(agentSupport), call(evaluatePath, "payments.refund", `{}`))
	expectError(t, rec, http.StatusBadRequest, CodeArgsSchemaInvalid, "arguments")
}

// The order is: authenticate, body and envelope, authorize, registry, schema.
func TestChecksRunInTheDocumentedOrder(t *testing.T) {
	h := newToolHandler()
	noGrant := asAgent(agentNoGrant)

	// An unauthenticated request is 401 whatever it says.
	expectError(t, postRequest(h, evaluatePath, http.Header{"Content-Type": {"application/json"}}, `{`), 401, CodeUnauthenticated, "")

	// For an authenticated agent, a broken body or envelope is reported as such:
	// the tool name is not known yet, so there is nothing to authorize.
	expectError(t, postRequest(h, evaluatePath, noGrant, `{`), 400, CodeInvalidJSON, "")
	expectError(t, postRequest(h, evaluatePath, noGrant, `{"tool_name":"orders.lookup"}`), 400, CodeInvalidRequest, "arguments")
	expectError(t, postRequest(h, executePath, noGrant, `{"tool_name":"orders.lookup","arguments":{}}`), 400, CodeInvalidRequest, "idempotency_key")
	expectError(t, postRequest(h, evaluatePath, noGrant, `{"tool_name":"orders.lookup","arguments":{},"agent_id":"tester_bot"}`), 400, CodeInvalidRequest, "")

	// A well-formed envelope from an agent with no permission is 403.
	expectError(t, postRequest(h, evaluatePath, noGrant, validEval), 403, CodePermissionDenied, "tool_name")
}

// ---------------------------------------------------------------------------
// Identity comes from the credential and from nowhere else

func TestIdentityIsNeverTakenFromTheRequest(t *testing.T) {
	h := newToolHandler()
	refund := call(evaluatePath, "payments.refund", refundArgs)

	// reader_bot may not refund. Nothing it adds to the request changes that.
	for name, header := range map[string]http.Header{
		"X-Agent-ID":                     {"X-Agent-Id": {agentSupport}},
		"X-Agent-Name":                   {"X-Agent-Name": {agentSupport}},
		"X-Forwarded-User":               {"X-Forwarded-User": {agentSupport}},
		"X-Roles":                        {"X-Roles": {"admin"}},
		"Cookie":                         {"agent_id": {agentSupport}, "Cookie": {"agent_id=" + agentSupport}},
		"a second, valid token as query": {},
	} {
		h2 := asAgent(agentReader)
		for k, vs := range header {
			h2[k] = vs
		}
		path := evaluatePath
		if strings.Contains(name, "query") {
			path += "?token=" + tokenFor(agentSupport) + "&agent_id=" + agentSupport
		}
		rec := postRequest(h, path, h2, refund)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403: %s", name, rec.Code, rec.Body.String())
		}
	}

	// An agent_id (or roles, or tenant) in the body is an unknown envelope field.
	for _, extra := range []string{`"agent_id":"support_bot"`, `"agent":"support_bot"`, `"roles":["admin"]`, `"principal":"support_bot"`, `"authenticated":true`} {
		body := `{"tool_name":"payments.refund","arguments":` + refundArgs + `,` + extra + `}`
		expectError(t, postRequest(h, evaluatePath, asAgent(agentReader), body), 400, CodeInvalidRequest, "")
		expectError(t, postRequest(h, evaluatePath, asAgent(agentSupport), body), 400, CodeInvalidRequest, "")
	}

	// Inside "arguments" an agent_id is just an argument, and the tool schema
	// refuses it (additionalProperties is false). It never reaches authorization.
	body := `{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_a","order_id":"ord_1","agent_id":"support_bot"}}`
	expectError(t, postRequest(h, evaluatePath, asAgent(agentReader), body), 400, CodeArgsSchemaInvalid, "arguments")
}

func TestRequireAgentStoresTheVerifiedPrincipalAndHidesTheCredential(t *testing.T) {
	var gotAgent, gotAuth string
	var gotOK bool
	var gotAuthValues []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		gotAgent, gotOK = p.AgentID(), ok
		gotAuth = r.Header.Get("Authorization")
		gotAuthValues = r.Header.Values("Authorization")
		w.WriteHeader(http.StatusNoContent)
	})
	h := RequireAgent(testAuth().authenticator)(next)

	req := httptest.NewRequest(http.MethodPost, evaluatePath, strings.NewReader("{}"))
	req.Header.Set("Authorization", bearer(agentSupport))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent || !gotOK || gotAgent != agentSupport {
		t.Fatalf("status %d, principal %q ok=%v", rec.Code, gotAgent, gotOK)
	}
	if gotAuth != "" || len(gotAuthValues) != 0 {
		t.Errorf("the next handler can still see the credential: %q", gotAuth)
	}
}

func TestPrincipalFromContextWithoutMiddleware(t *testing.T) {
	if p, ok := PrincipalFromContext(context.Background()); ok || !p.IsZero() {
		t.Fatal("an empty context must not yield a principal")
	}
	ctx := context.WithValue(context.Background(), principalKey{}, authn.Principal{})
	if _, ok := PrincipalFromContext(ctx); ok {
		t.Fatal("the zero principal must not count as authenticated")
	}
	ctx = context.WithValue(context.Background(), principalKey{}, "support_bot")
	if _, ok := PrincipalFromContext(ctx); ok {
		t.Fatal("a plain string must not count as a principal")
	}
	// A context key of another type with the same name cannot collide.
	type principalKey struct{}
	ctx = context.WithValue(context.Background(), principalKey{}, authn.Principal{})
	if _, ok := PrincipalFromContext(ctx); ok {
		t.Fatal("a foreign key must not set the principal")
	}
}

// The handler does not trust that the middleware ran.
func TestToolCallHandlerRefusesARequestThatWasNeverAuthenticated(t *testing.T) {
	// Only the request-ID middleware wraps the handler: RequireAgent never runs.
	h := RequestID(toolCallHandler(kindEvaluate, testRegistry(), testAuth().authorizer, nil, slog.New(slog.NewTextHandler(io.Discard, nil))))
	for _, path := range bothEndpoints {
		body := &tripwire{t: t}
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", bearer(agentTester)) // present, but never verified
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
		if body.read != 0 {
			t.Errorf("%s: the handler read the body of an unauthenticated request", path)
		}
	}
}

// ---------------------------------------------------------------------------
// Fail closed

func TestHandlerWithoutAnAuthenticatorRejectsEveryToolCall(t *testing.T) {
	health := NewHealth(nil)
	health.SetReady(true)
	h := NewHandler(Options{Health: health, Registry: testRegistry(), Authorizer: testAuth().authorizer}) // no Authenticator
	for _, agent := range []string{agentTester, agentSupport} {
		for _, path := range bothEndpoints {
			rec := postRequest(h, path, asAgent(agent), call(path, "orders.lookup", lookupArgs))
			expectError(t, rec, http.StatusUnauthorized, CodeUnauthenticated, "")
		}
	}
}

func TestHandlerWithoutAnAuthorizerForbidsEveryTool(t *testing.T) {
	health := NewHealth(nil)
	health.SetReady(true)
	h := NewHandler(Options{Health: health, Registry: testRegistry(), Authenticator: testAuth().authenticator}) // no Authorizer
	for _, path := range bothEndpoints {
		rec := postRequest(h, path, asAgent(agentTester), call(path, "orders.lookup", lookupArgs))
		expectError(t, rec, http.StatusForbidden, CodePermissionDenied, "tool_name")
	}
}

func TestEmptyAuthenticatorAndAuthorizerDenyEverything(t *testing.T) {
	a, err := authn.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	z, err := authz.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	health := NewHealth(nil)
	health.SetReady(true)
	h := NewHandler(Options{Health: health, Registry: testRegistry(), Authenticator: a, Authorizer: z})
	expectError(t, postRequest(h, evaluatePath, asAgent(agentTester), validEval), 401, CodeUnauthenticated, "")
}

// If the permission table and the registry ever disagree (startup prevents
// this), the registry check still answers 404 rather than reaching the schema.
func TestAGrantForAnUnregisteredToolStillStopsAtTheRegistry(t *testing.T) {
	z, err := authz.New(map[string][]string{agentSupport: {"orders.lookup", "ghost.tool"}})
	if err != nil {
		t.Fatal(err)
	}
	health := NewHealth(nil)
	health.SetReady(true)
	h := NewHandler(Options{Health: health, Registry: testRegistry(), Authenticator: testAuth().authenticator, Authorizer: z})
	rec := postRequest(h, evaluatePath, asAgent(agentSupport), call(evaluatePath, "ghost.tool", `{}`))
	expectError(t, rec, http.StatusNotFound, CodeToolUnknown, "tool_name")
}

// ---------------------------------------------------------------------------
// Routes outside the tool-call endpoints

func TestHealthAndRoutingStayOpen(t *testing.T) {
	h := newToolHandler()
	for _, path := range []string{"/healthz", "/readyz"} {
		if rec := do(h, http.MethodGet, path); rec.Code != http.StatusOK {
			t.Errorf("%s = %d without credentials, want 200", path, rec.Code)
		}
	}
	// Wrong methods and unknown paths are answered by the router before any
	// authentication, with the fixed error bodies.
	expectError(t, do(h, http.MethodGet, evaluatePath), http.StatusMethodNotAllowed, CodeMethodNotAllowed, "")
	expectError(t, do(h, http.MethodPut, executePath), http.StatusMethodNotAllowed, CodeMethodNotAllowed, "")
	expectError(t, do(h, http.MethodGet, "/v1/unknown"), http.StatusNotFound, CodeNotFound, "")
}

// ---------------------------------------------------------------------------
// No credential material in responses or logs

func TestNoCredentialIsEverLoggedOrReturned(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	health := NewHealth(logger)
	health.SetReady(true)
	h := NewHandler(withAuth(Options{Logger: logger, Health: health, Registry: testRegistry()}))

	good := tokenFor(agentSupport)
	goodSecret := strings.SplitN(good, ".", 2)[1]
	const bodyCanary = "BODY-CANARY-7741"
	const badToken = "sapi_leakcheck0000000." + "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"

	var bodies []string
	send := func(header http.Header, path, body string) {
		rec := postRequest(h, path, header, body)
		bodies = append(bodies, rec.Body.String())
		for _, v := range rec.Header() {
			bodies = append(bodies, strings.Join(v, ","))
		}
	}
	envelope := func(extra string) string {
		return `{"tool_name":"orders.lookup","arguments":{"tenant_id":"` + bodyCanary + `","order_id":"ord_1"` + extra + `}}`
	}
	send(http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + badToken}}, evaluatePath, envelope("")) // 401
	send(http.Header{"Content-Type": {"application/json"}, "Authorization": {"Basic " + good}}, evaluatePath, envelope(""))      // 401
	send(http.Header{"Content-Type": {"application/json"}}, evaluatePath, envelope(""))                                          // 401
	send(asAgent(agentReader), evaluatePath, `{"tool_name":"payments.refund","arguments":{"x":"`+bodyCanary+`"}}`)               // 403
	send(asAgent(agentSupport), evaluatePath, envelope(""))                                                                      // 400 schema
	send(asAgent(agentSupport), evaluatePath, `{"tool_name":"orders.lookup","arguments":{`)                                      // 400 syntax
	send(asAgent(agentSupport), evaluatePath, call(evaluatePath, "orders.lookup", lookupArgs))                                   // 503

	everything := logs.String() + "\n" + strings.Join(bodies, "\n")
	for _, secret := range []string{
		good, goodSecret, tokenFor(agentReader), strings.SplitN(tokenFor(agentReader), ".", 2)[1], badToken, "ZZZZZZZZZZZZ",
		authn.FormatHash(authn.HashSecret(goodSecret)), authn.FormatHash(authn.HashSecret(goodSecret))[7:],
	} {
		if strings.Contains(everything, secret) {
			t.Errorf("credential material %.14s... appears in a log or response", secret)
		}
	}
	logged := logs.String()
	for _, leak := range []string{"Bearer", "Authorization", "authorization", bodyCanary, "agent_id", "sha256"} {
		if strings.Contains(logged, leak) {
			t.Errorf("the log contains %q:\n%s", leak, logged)
		}
	}
	// The access log is still one line per request, with its usual fields.
	if got := strings.Count(logged, `"msg":"request"`); got != 7 {
		t.Errorf("expected 7 access-log lines, got %d", got)
	}
	for _, want := range []string{`"status":401`, `"status":403`, `"status":400`, `"status":503`} {
		if !strings.Contains(logged, want) {
			t.Errorf("log is missing %s", want)
		}
	}
	// M3 adds no per-denial log lines: only the access log is written.
	if strings.Contains(logged, "denied") || strings.Contains(logged, "authentication failed") || strings.Contains(logged, "agent") {
		t.Errorf("unexpected authentication or authorization log output:\n%s", logged)
	}
}

// A panic behind the authentication middleware must not log the credential
// either: Recover records only the panic's type.
func TestAPanicAfterAuthenticationDoesNotLogTheCredential(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	panicking := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom " + r.Header.Get("Authorization") + tokenFor(agentSupport))
	})
	h := RequestID(AccessLog(logger)(Recover(logger)(RequireAgent(testAuth().authenticator)(panicking))))

	req := httptest.NewRequest(http.MethodPost, evaluatePath, strings.NewReader("{}"))
	req.Header.Set("Authorization", bearer(agentSupport))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, secret := range []string{tokenFor(agentSupport), "Bearer"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(rec.Body.String(), secret) {
			t.Errorf("panic path leaked %.10s...", secret)
		}
	}
}

// ---------------------------------------------------------------------------
// Concurrency: one request's identity never leaks into another

func TestConcurrentRequestsKeepTheirOwnIdentity(t *testing.T) {
	h := newToolHandler()
	refund := call(evaluatePath, "payments.refund", refundArgs)
	var wg sync.WaitGroup
	fail := make(chan string, 16)
	for w := 0; w < 24; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 80; i++ {
				var agent string
				var want int
				switch (w + i) % 4 {
				case 0:
					agent, want = agentReader, http.StatusForbidden
				case 1:
					agent, want = agentSupport, http.StatusServiceUnavailable
				case 2:
					agent, want = agentNoGrant, http.StatusForbidden
				default:
					agent, want = "", http.StatusUnauthorized
				}
				header := http.Header{"Content-Type": {"application/json"}}
				if agent != "" {
					header.Set("Authorization", bearer(agent))
				}
				rec := postRequest(h, evaluatePath, header, refund)
				if rec.Code != want {
					select {
					case fail <- fmt.Sprintf("%q: status %d, want %d", agent, rec.Code, want):
					default:
					}
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(fail)
	for msg := range fail {
		t.Error(msg)
	}
}

// RequireAgent must itself stop an unauthenticated request. The tool-call
// handler also refuses one (defense in depth), so this test puts a probe behind
// the middleware to see that the next handler is never reached.
func TestRequireAgentNeverCallsTheNextHandlerWithoutAValidCredential(t *testing.T) {
	reached := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ })
	h := RequestID(RequireAgent(testAuth().authenticator)(next))
	for name, header := range unauthenticatedHeaders(t) {
		rec := postRequest(h, evaluatePath, header, "{}")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
	if reached != 0 {
		t.Fatalf("the next handler ran %d time(s) for unauthenticated requests", reached)
	}
	var nilAuth *authn.Authenticator
	if rec := postRequest(RequireAgent(nilAuth)(next), evaluatePath, asAgent(agentTester), "{}"); rec.Code != http.StatusUnauthorized || reached != 0 {
		t.Fatalf("a nil Authenticator let a request through (status %d, reached %d)", rec.Code, reached)
	}
	// And it does call the next handler for a valid credential.
	postRequest(h, evaluatePath, asAgent(agentSupport), "{}")
	if reached != 1 {
		t.Fatalf("next handler ran %d times for one valid request", reached)
	}
}
