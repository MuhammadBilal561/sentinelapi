package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// failStartup runs the service with the given environment and requires it to
// exit with the configuration error code without ever listening.
func failStartup(t *testing.T, env map[string]string) (stdout, stderr string) {
	t.Helper()
	addr := freeAddr(t)
	env["HTTP_ADDR"] = addr
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() { done <- run(context.Background(), envLookup(env), &out, &errOut) }()
	select {
	case code := <-done:
		if code != exitConfig {
			t.Fatalf("exit code = %d, want %d; stdout: %s stderr: %s", code, exitConfig, out.String(), errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run kept running with an unusable configuration")
	}
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Fatalf("something is listening on %s after a failed startup", addr)
	}
	if indexOf(logMessages(t, out.String()), "server listening") >= 0 {
		t.Error("logged \"server listening\" although startup failed")
	}
	return out.String(), errOut.String()
}

func baseEnv(t *testing.T) map[string]string {
	return map[string]string{"TOOL_REGISTRY_PATH": exampleRegistryPath(), "AGENT_CONFIG_PATH": validAgentsPath(t)}
}

func TestStartupRequiresAgentConfigPath(t *testing.T) {
	for name, set := range map[string]func(map[string]string){
		"unset":      func(e map[string]string) { delete(e, "AGENT_CONFIG_PATH") },
		"empty":      func(e map[string]string) { e["AGENT_CONFIG_PATH"] = "" },
		"whitespace": func(e map[string]string) { e["AGENT_CONFIG_PATH"] = "  " },
	} {
		t.Run(name, func(t *testing.T) {
			env := baseEnv(t)
			set(env)
			stdout, stderr := failStartup(t, env)
			if !strings.Contains(stderr, "AGENT_CONFIG_PATH") || !strings.Contains(stderr, "required") {
				t.Errorf("stderr should say AGENT_CONFIG_PATH is required: %q", stderr)
			}
			if stdout != "" {
				t.Errorf("nothing should be logged before the configuration is valid: %q", stdout)
			}
		})
	}
}

func TestStartupDoesNotFallBackToAnExampleAgentFile(t *testing.T) {
	// From the repository root the example file exists, and still must not be used.
	t.Chdir(repoRoot())
	env := map[string]string{"TOOL_REGISTRY_PATH": exampleRegistryPath()}
	failStartup(t, env)
}

func TestStartupFailsClosedWithAnUnusableAgentFile(t *testing.T) {
	good := string(testAgentsJSON())
	readerHash := strings.TrimSpace(strings.SplitN(strings.SplitN(good, `"hash":"`, 2)[1], `"`, 2)[0])
	cases := map[string]string{
		"missing file":      "",
		"directory":         "DIR",
		"empty file":        writeAgents(t, nil),
		"malformed JSON":    writeAgents(t, []byte(`{"agents_version":1,"agents":[`)),
		"duplicate key":     writeAgents(t, []byte(strings.Replace(good, `"agents_version":1`, `"agents_version":1,"agents_version":1`, 1))),
		"unknown field":     writeAgents(t, []byte(strings.Replace(good, `"agents_version":1`, `"agents_version":1,"roles":[]`, 1))),
		"no agents":         writeAgents(t, []byte(`{"agents_version":1,"agents":[]}`)),
		"unregistered tool": writeAgents(t, []byte(strings.Replace(good, `"orders.lookup"]},{`, `"orders.refund"]},{`, 1))),
		"wildcard tool":     writeAgents(t, []byte(strings.Replace(good, `"orders.lookup"]},{`, `"*"]},{`, 1))),
		"bad hash":          writeAgents(t, []byte(strings.Replace(good, readerHash, "sha256:nothex", 1))),
		"duplicate agent":   writeAgents(t, []byte(strings.Replace(good, `"support_bot"`, `"reader_bot"`, 1))),
	}
	cases["directory"] = t.TempDir()
	cases["missing file"] = cases["directory"] + "/absent.json"
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			env := baseEnv(t)
			env["AGENT_CONFIG_PATH"] = path
			stdout, stderr := failStartup(t, env)
			msgs := logMessages(t, stdout)
			if indexOf(msgs, "cannot load agent configuration") < 0 {
				t.Errorf("missing the startup error in logs: %v", msgs)
			}
			if indexOf(msgs, "agent configuration loaded") >= 0 {
				t.Error("claimed the agent configuration was loaded")
			}
			if stderr != "" {
				t.Errorf("unexpected stderr: %q", stderr)
			}
		})
	}
}

// One good agent next to one bad agent must not give a half-loaded service.
func TestAPartialAgentFileIsNeverServed(t *testing.T) {
	good := string(testAgentsJSON())
	bad := strings.Replace(good, `"payments.refund"`, `"payments.reverse"`, 1) // second agent names an unregistered tool
	env := baseEnv(t)
	env["AGENT_CONFIG_PATH"] = writeAgents(t, []byte(bad))
	failStartup(t, env)
}

func TestAgentConfigErrorsNeverEchoCredentials(t *testing.T) {
	token := testToken(testReaderAgent)
	// An operator pastes the TOKEN where the hash belongs.
	bad := strings.Replace(string(testAgentsJSON()), authnHashOf(testReaderAgent), token, 1)
	env := baseEnv(t)
	env["AGENT_CONFIG_PATH"] = writeAgents(t, []byte(bad))
	stdout, stderr := failStartup(t, env)
	secret := strings.SplitN(token, ".", 2)[1]
	for _, leak := range []string{token, secret, testKey(1).ID} {
		if strings.Contains(stdout+stderr, leak) {
			t.Errorf("startup output repeats credential material %.12s...: %s", leak, stdout)
		}
	}
	if !strings.Contains(stdout, "cannot load agent configuration") {
		t.Errorf("expected the startup error: %s", stdout)
	}
}

func authnHashOf(agent string) string {
	switch agent {
	case testReaderAgent:
		return hashText(testKey(1))
	}
	return hashText(testKey(2))
}

func TestStartupLoadsRegistryBeforeAgentsBeforeListening(t *testing.T) {
	_, cancel, done, out := startServer(t, "127.0.0.1:0", 3*time.Second)
	defer func() { cancel(); <-done }()
	msgs := logMessages(t, out.String())
	reg, ag, ls := indexOf(msgs, "tool registry loaded"), indexOf(msgs, "agent configuration loaded"), indexOf(msgs, "server listening")
	if reg < 0 || ag < 0 || ls < 0 || !(reg < ag && ag < ls) {
		t.Fatalf("expected registry, then agents, then listening: %v", msgs)
	}
	if strings.Contains(out.String(), testToken(testSupportAgent)) || strings.Contains(out.String(), testKey(2).ID) {
		t.Error("startup logs contain credential material")
	}
}

func TestBrokenRegistryIsReportedBeforeAgentsAreRead(t *testing.T) {
	env := baseEnv(t)
	env["TOOL_REGISTRY_PATH"] = writeAgents(t, []byte(`{`)) // not a registry
	env["AGENT_CONFIG_PATH"] = writeAgents(t, []byte(`{`))  // not agents either
	stdout, _ := failStartup(t, env)
	msgs := logMessages(t, stdout)
	if indexOf(msgs, "cannot load tool registry") < 0 || indexOf(msgs, "cannot load agent configuration") >= 0 {
		t.Errorf("expected only the registry error: %v", msgs)
	}
}

// do sends one request to the running service and returns status and body.
func do(t *testing.T, client *http.Client, addr, method, path, token, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

// End to end over a real TCP connection: authentication, authorization, and
// that no credential reaches the logs.
func TestRunningServiceAuthenticatesAndAuthorizes(t *testing.T) {
	addr, cancel, done, out := startServer(t, "127.0.0.1:0", 3*time.Second)
	client := newTestClient(t)

	const lookup = `{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1042"}}`
	const refund = `{"tool_name":"payments.refund","arguments":{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":500,"reason":"x"}}`
	const ghost = `{"tool_name":"no.such.tool","arguments":{}}`
	reader, support := testToken(testReaderAgent), testToken(testSupportAgent)

	for _, tc := range []struct {
		name, token, body string
		status            int
		code              string
	}{
		{"no credential", "", lookup, 401, "UNAUTHENTICATED"},
		{"garbage credential", "not-a-token", lookup, 401, "UNAUTHENTICATED"},
		{"reader may look up", reader, lookup, 501, "NOT_IMPLEMENTED"},
		{"reader may not refund", reader, refund, 403, "PERMISSION_DENIED"},
		{"reader asking for a ghost tool", reader, ghost, 403, "PERMISSION_DENIED"},
		{"support may refund", support, refund, 501, "NOT_IMPLEMENTED"},
		{"support may not close accounts", support, `{"tool_name":"accounts.close","arguments":{}}`, 403, "PERMISSION_DENIED"},
		{"permitted tool, bad arguments", support, `{"tool_name":"orders.lookup","arguments":{}}`, 400, "ARGS_SCHEMA_INVALID"},
		{"body names another agent", reader, `{"tool_name":"orders.lookup","arguments":{},"agent_id":"support_bot"}`, 400, "INVALID_REQUEST"},
	} {
		status, body, hdr := do(t, client, addr, http.MethodPost, "/v1/tool-calls/evaluate", tc.token, tc.body)
		if status != tc.status || !strings.Contains(body, `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s; want %d %s", tc.name, status, body, tc.status, tc.code)
		}
		if (status == 401) != (hdr.Get("WWW-Authenticate") == "Bearer") {
			t.Errorf("%s: WWW-Authenticate = %q on a %d", tc.name, hdr.Get("WWW-Authenticate"), status)
		}
	}

	// The health endpoints stay open.
	if status, _, _ := do(t, client, addr, http.MethodGet, "/healthz", "", ""); status != 200 {
		t.Errorf("/healthz = %d", status)
	}
	if status, _, _ := do(t, client, addr, http.MethodGet, "/readyz", "", ""); status != 200 {
		t.Errorf("/readyz = %d", status)
	}

	cancel()
	<-done
	logs := out.String()
	for _, leak := range []string{reader, support, strings.SplitN(reader, ".", 2)[1], strings.SplitN(support, ".", 2)[1], "Bearer", "Authorization", "not-a-token", "t_acme", "ord_1042"} {
		if strings.Contains(logs, leak) {
			t.Errorf("logs contain %q:\n%s", leak, logs)
		}
	}
}

// The shipped example agent file must start the service, and must not let
// anyone in: it holds placeholder hashes only.
func TestExampleAgentFileStartsButAuthenticatesNoOne(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out, errOut := &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, envLookup(map[string]string{
			"HTTP_ADDR": "127.0.0.1:0", "TOOL_REGISTRY_PATH": exampleRegistryPath(), "AGENT_CONFIG_PATH": exampleAgentsPath(),
		}), out, errOut)
	}()
	addr := waitListening(t, out)
	client := newTestClient(t)
	for _, tok := range []string{testToken(testReaderAgent), testToken(testSupportAgent), "examplekey0001", "sapi_examplekey0001." + strings.Repeat("A", 43)} {
		status, _, _ := do(t, client, addr, http.MethodPost, "/v1/tool-calls/evaluate", tok,
			`{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_a","order_id":"ord_1"}}`)
		if status != http.StatusUnauthorized {
			t.Errorf("token %.12s... got %d, want 401", tok, status)
		}
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
}

func waitListening(t *testing.T, out *syncBuffer) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(out.String(), "\n") {
			if i := strings.Index(line, `"msg":"server listening","addr":"`); i >= 0 {
				rest := line[i+len(`"msg":"server listening","addr":"`):]
				return rest[:strings.IndexByte(rest, '"')]
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server did not report listening: %s", out.String())
	return ""
}
