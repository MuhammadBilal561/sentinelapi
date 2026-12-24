package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for use by the server goroutine and the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func envLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := env[k]; return v, ok }
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	var stdout, stderr syncBuffer
	code := run(context.Background(), envLookup(map[string]string{
		"HTTP_ADDR": "not-an-address",
		"LOG_LEVEL": "loud",
	}), &stdout, &stderr)

	if code != exitConfig {
		t.Fatalf("exit code = %d, want %d", code, exitConfig)
	}
	for _, want := range []string{"HTTP_ADDR", "LOG_LEVEL"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr missing %s: %q", want, stderr.String())
		}
	}
	if stdout.String() != "" {
		t.Errorf("nothing should be logged before config is valid, got %q", stdout.String())
	}
}

func TestRunFailsWhenAddressInUse(t *testing.T) {
	first, firstCancel, firstDone, _ := startServer(t, "127.0.0.1:0", 3*time.Second)
	defer func() { firstCancel(); <-firstDone }()

	var stdout, stderr syncBuffer
	code := run(context.Background(), envLookup(map[string]string{
		"HTTP_ADDR": first, "TOOL_REGISTRY_PATH": exampleRegistryPath(),
		"AGENT_CONFIG_PATH": validAgentsPath(t), "POLICY_CONFIG_PATH": validPolicyPath(t),
		"REVIEWER_CONFIG_PATH": validReviewersPath(t), "APPROVAL_AUDIT_BACKEND": "memory", "RESOURCE_OWNERSHIP_BACKEND": "static", "RESOURCE_OWNERSHIP_PATH": validOwnershipPath(t),
	}), &stdout, &stderr)
	if code != exitRuntime {
		t.Fatalf("exit code = %d, want %d; logs: %s", code, exitRuntime, stdout.String())
	}
	if !strings.Contains(stdout.String(), "cannot listen") {
		t.Errorf("expected a clear listen error in logs, got %q", stdout.String())
	}
}

func TestRunServesAndShutsDownGracefully(t *testing.T) {
	addr, cancel, done, out := startServer(t, "127.0.0.1:0", 3*time.Second)
	client := newTestClient(t)

	for _, tc := range []struct{ path, wantBody string }{
		{"/healthz", `{"status":"ok"}`},
		{"/readyz", `{"status":"ready"}`},
	} {
		resp, body := get(t, client, "http://"+addr+tc.path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, resp.StatusCode)
		}
		if got := strings.TrimSpace(string(body)); got != tc.wantBody {
			t.Errorf("GET %s body = %q, want %q", tc.path, got, tc.wantBody)
		}
		if resp.Header.Get("X-Request-ID") == "" {
			t.Errorf("GET %s missing X-Request-ID", tc.path)
		}
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("exit code = %d, want 0; logs: %s", code, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after shutdown signal")
	}
	startupEntries := logEntries(t, out.String(), "startup_summary")
	if len(startupEntries) != 1 {
		t.Fatalf("startup summaries = %d, want 1", len(startupEntries))
	}
	requireSummary(t, startupEntries[0], "startup_summary", "success", "")
	if deps, ok := startupEntries[0]["readiness_dependencies"].(float64); !ok || deps < 0 {
		t.Fatalf("readiness_dependencies = %v, want non-negative number", startupEntries[0]["readiness_dependencies"])
	}
	shutdownEntries := logEntries(t, out.String(), "shutdown_summary")
	if len(shutdownEntries) != 1 {
		t.Fatalf("shutdown summaries = %d, want 1", len(shutdownEntries))
	}
	requireSummary(t, shutdownEntries[0], "shutdown_summary", "success", "signal")
	readinessEntries := logEntries(t, out.String(), "readiness_transition")
	if len(readinessEntries) != 2 {
		t.Fatalf("readiness transitions = %d, want 2: %s", len(readinessEntries), out.String())
	}
	for i, want := range []struct{ outcome, reason string }{
		{"ready", "startup_complete"},
		{"not_ready", "shutdown"},
	} {
		entry := readinessEntries[i]
		if entry["outcome"] != want.outcome || entry["reason"] != want.reason {
			t.Fatalf("readiness transition %d = %v, want outcome=%s reason=%s",
				i, entry, want.outcome, want.reason)
		}
		if _, ok := entry["request_id"]; ok {
			t.Fatalf("lifecycle readiness transition %d unexpectedly has request_id: %v", i, entry)
		}
	}
}

// A genuine shutdown failure must be reported, not hidden. http.Server.Shutdown
// treats a connection that has not yet sent a request header as busy for its
// first 5 seconds, so an idle raw connection keeps the drain open past a short
// shutdown timeout. run must then give up, close the connections and exit
// non-zero.
func TestRunReportsGracefulShutdownFailure(t *testing.T) {
	addr, cancel, done, out := startServer(t, "127.0.0.1:0", 200*time.Millisecond)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Connections are accepted in order, so once this request is served the
	// server has also accepted the silent connection above.
	resp, _ := get(t, newTestClient(t), "http://"+addr+"/healthz")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-done:
		if code != exitRuntime {
			t.Fatalf("exit code = %d, want %d; logs: %s", code, exitRuntime, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after shutdown signal")
	}
	if got := len(logEntries(t, out.String(), "startup_summary")); got != 1 {
		t.Fatalf("startup summaries = %d, want 1", got)
	}
	failedEntries := logEntries(t, out.String(), "shutdown_summary")
	if len(failedEntries) != 1 {
		t.Fatalf("shutdown summaries = %d, want 1", len(failedEntries))
	}
	requireSummary(t, failedEntries[0], "shutdown_summary", "failure", "timeout")
}

// newTestClient returns an HTTP client that never reuses connections, so no
// keep-alive or spare connection can outlive a request and affect shutdown.
func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// get performs a GET, reads the whole body to EOF and closes it, failing the
// test on any error. The returned response has an already-closed body.
func get(t *testing.T, client *http.Client, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("GET %s: reading body: %v", url, readErr)
	}
	if closeErr != nil {
		t.Fatalf("GET %s: closing body: %v", url, closeErr)
	}
	return resp, body
}

// startServer runs the service on addr and returns the address it bound, a
// function that triggers shutdown, a channel that yields the exit code, and
// the log buffer.
func startServer(t *testing.T, addr string, shutdownTimeout time.Duration) (string, context.CancelFunc, <-chan int, *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out, errOut := &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	agentsPath := validAgentsPath(t)
	policyPath := validPolicyPath(t)
	go func() {
		// The registry path is always set explicitly (and absolute), so the test
		// does not depend on the working directory.
		done <- run(ctx, envLookup(map[string]string{
			"HTTP_ADDR": addr, "SHUTDOWN_TIMEOUT": shutdownTimeout.String(),
			"TOOL_REGISTRY_PATH":     exampleRegistryPath(),
			"AGENT_CONFIG_PATH":      agentsPath,
			"POLICY_CONFIG_PATH":     policyPath,
			"REVIEWER_CONFIG_PATH":   validReviewersPath(t),
			"APPROVAL_AUDIT_BACKEND": "memory", "RESOURCE_OWNERSHIP_BACKEND": "static", "RESOURCE_OWNERSHIP_PATH": validOwnershipPath(t),
		}), out, errOut)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(out.String(), "\n") {
			var entry struct {
				Msg  string `json:"msg"`
				Addr string `json:"addr"`
			}
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "server listening" {
				return entry.Addr, cancel, done, out
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatalf("server did not report listening; logs: %s %s", out.String(), errOut.String())
	return "", nil, nil, nil
}

func logEntries(t *testing.T, logs, event string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["event"] == event {
			entries = append(entries, entry)
		}
	}
	return entries
}

func TestClosePoolDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if ok := closePool(logger, "approval/audit", func() error { return nil }); !ok {
		t.Fatal("successful pool close reported failure")
	}
	logEntry(t, logs.String(), "approval/audit database pool closed")
	logs.Reset()
	if ok := closePool(logger, "approval/audit", func() error { return errors.New("secret database detail") }); ok {
		t.Fatal("failed pool close reported success")
	}
	entry := logEntry(t, logs.String(), "cannot close approval/audit database pool")
	if strings.Contains(entry["msg"].(string), "secret") {
		t.Fatal("pool close error leaked details")
	}
}

func TestShutdownReason(t *testing.T) {
	if got := shutdownReason(context.DeadlineExceeded, context.Background()); got != "timeout" {
		t.Fatalf("deadline reason = %s", got)
	}
	if got := shutdownReason(errors.New("other"), context.Background()); got != "shutdown_error" {
		t.Fatalf("other reason = %s", got)
	}
}

func logEntry(t *testing.T, logs, message string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(logs, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["msg"] == message {
			return entry
		}
	}
	t.Fatalf("log entry %q not found in: %s", message, logs)
	return nil
}

func requireSummary(t *testing.T, entry map[string]any, event, outcome, reason string) {
	t.Helper()
	if entry["event"] != event || entry["outcome"] != outcome {
		t.Fatalf("summary = %+v, want event=%s outcome=%s", entry, event, outcome)
	}
	if reason != "" && entry["reason"] != reason {
		t.Fatalf("summary reason = %v, want %s", entry["reason"], reason)
	}
	duration, ok := entry["duration_ms"].(float64)
	if !ok || duration < 0 {
		t.Fatalf("summary duration_ms = %v, want non-negative number", entry["duration_ms"])
	}
}

func TestCleanupAllAttemptsBothInOrder(t *testing.T) {
	cases := []struct {
		name        string
		approvalOK  bool
		ownershipOK bool
		want        bool
	}{
		{"both succeed", true, true, true},
		{"approval fails", false, true, false},
		{"ownership fails", true, false, false},
		{"both fail", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			got := cleanupAll(
				func() bool { calls = append(calls, "approval"); return tc.approvalOK },
				func() bool { calls = append(calls, "ownership"); return tc.ownershipOK },
			)
			if got != tc.want {
				t.Fatalf("cleanupAll = %v, want %v", got, tc.want)
			}
			if strings.Join(calls, ",") != "approval,ownership" {
				t.Fatalf("cleanup call order = %v", calls)
			}
		})
	}
}

func TestOnceCleanupCachesFirstResult(t *testing.T) {
	for _, first := range []bool{true, false} {
		calls := 0
		cleanup := onceCleanup(func() bool {
			calls++
			return first
		})
		if got := cleanup(); got != first {
			t.Fatalf("first cleanup result = %v, want %v", got, first)
		}
		if got := cleanup(); got != first {
			t.Fatalf("cached cleanup result = %v, want %v", got, first)
		}
		if calls != 1 {
			t.Fatalf("cleanup calls = %d, want 1", calls)
		}
	}
	if cleanupOutcome(true) != "success" || cleanupOutcome(false) != "failure" {
		t.Fatal("cleanupOutcome returned an unexpected fixed value")
	}
}

type fakeShutdownServer struct {
	shutdown    func(context.Context) error
	closeCalled bool
}

func (f *fakeShutdownServer) Shutdown(ctx context.Context) error {
	if f.shutdown == nil {
		return nil
	}
	return f.shutdown(ctx)
}

func (f *fakeShutdownServer) Close() error {
	f.closeCalled = true
	return nil
}

func newTestLogger(out io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestShutdownRunCleanupOutcomes(t *testing.T) {
	cases := []struct {
		name          string
		approvalOK    bool
		ownershipOK   bool
		wantOutcome   string
		wantReason    string
		wantCleanup   string
		wantCleanupOK bool
	}{
		{"both succeed", true, true, "success", "signal", "success", true},
		{"approval fails", false, true, "failure", "cleanup_error", "failure", false},
		{"ownership fails", true, false, "failure", "cleanup_error", "failure", false},
		{"both fail", false, false, "failure", "cleanup_error", "failure", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			serveErr := make(chan error, 1)
			serveErr <- http.ErrServerClosed
			var calls []string
			approval := onceCleanup(func() bool {
				calls = append(calls, "approval")
				return tc.approvalOK
			})
			ownership := onceCleanup(func() bool {
				calls = append(calls, "ownership")
				return tc.ownershipOK
			})
			cleanup := func() bool {
				return cleanupAll(approval, ownership)
			}
			code := shutdownRun(newTestLogger(&logs), &fakeShutdownServer{}, serveErr, time.Second, cleanup, time.Now())
			if code != exitOK {
				t.Fatalf("exit code = %d, want %d; logs: %s", code, exitOK, logs.String())
			}
			entries := logEntries(t, logs.String(), "shutdown_summary")
			if len(entries) != 1 {
				t.Fatalf("shutdown summaries = %d, want 1; logs: %s", len(entries), logs.String())
			}
			requireSummary(t, entries[0], "shutdown_summary", tc.wantOutcome, tc.wantReason)
			if entries[0]["cleanup_outcome"] != tc.wantCleanup {
				t.Fatalf("cleanup_outcome = %v, want %s", entries[0]["cleanup_outcome"], tc.wantCleanup)
			}
			if strings.Join(calls, ",") != "approval,ownership" {
				t.Fatalf("cleanup call order = %v, want approval,ownership", calls)
			}
			if after := cleanup(); after != tc.wantCleanupOK {
				t.Fatalf("deferred cleanup result = %v, want %v", after, tc.wantCleanupOK)
			}
			if strings.Join(calls, ",") != "approval,ownership" {
				t.Fatalf("deferred cleanup repeated calls: %v", calls)
			}
			if got := len(logEntries(t, logs.String(), "shutdown_summary")); got != 1 {
				t.Fatalf("shutdown summaries after deferred cleanup = %d, want 1", got)
			}
		})
	}
}

func TestShutdownRunFailureReasons(t *testing.T) {
	cases := []struct {
		name       string
		shutdown   func(context.Context) error
		serveErr   error
		wantReason string
	}{
		{
			name: "timeout",
			shutdown: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			serveErr:   http.ErrServerClosed,
			wantReason: "timeout",
		},
		{
			name: "other shutdown error",
			shutdown: func(context.Context) error {
				return errors.New("postgres://user:secret@host/db shutdown detail")
			},
			serveErr:   http.ErrServerClosed,
			wantReason: "shutdown_error",
		},
		{
			name:       "serve error during shutdown",
			shutdown:   func(context.Context) error { return nil },
			serveErr:   errors.New("serve secret failure detail"),
			wantReason: "serve_error",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			serveErr := make(chan error, 1)
			if tc.serveErr != nil {
				serveErr <- tc.serveErr
			}
			srv := &fakeShutdownServer{shutdown: tc.shutdown}
			cleanupCalls := 0
			cleanup := func() bool {
				cleanupCalls++
				return true
			}
			code := shutdownRun(newTestLogger(&logs), srv, serveErr, 10*time.Millisecond, cleanup, time.Now())
			if code != exitRuntime {
				t.Fatalf("exit code = %d, want %d; logs: %s", code, exitRuntime, logs.String())
			}
			entries := logEntries(t, logs.String(), "shutdown_summary")
			if len(entries) != 1 {
				t.Fatalf("shutdown summaries = %d, want 1; logs: %s", len(entries), logs.String())
			}
			requireSummary(t, entries[0], "shutdown_summary", "failure", tc.wantReason)
			if entries[0]["cleanup_outcome"] != "success" {
				t.Fatalf("cleanup_outcome = %v, want success", entries[0]["cleanup_outcome"])
			}
			if cleanupCalls != 1 {
				t.Fatalf("cleanup calls = %d, want 1", cleanupCalls)
			}
			logsText := logs.String()
			for _, secret := range []string{"secret", "postgres://"} {
				if strings.Contains(logsText, secret) {
					t.Fatalf("shutdown summary leaked raw error detail %q: %s", secret, logsText)
				}
			}
			if tc.wantReason != "serve_error" && !srv.closeCalled {
				t.Fatal("failed shutdown did not close server connections")
			}
		})
	}
}

func TestShutdownRunSummaryFollowsCleanup(t *testing.T) {
	var logs bytes.Buffer
	serveErr := make(chan error, 1)
	serveErr <- http.ErrServerClosed
	approval := onceCleanup(func() bool {
		time.Sleep(25 * time.Millisecond)
		logs.WriteString("approval-cleanup-complete\n")
		return true
	})
	ownership := onceCleanup(func() bool {
		time.Sleep(25 * time.Millisecond)
		logs.WriteString("ownership-cleanup-complete\n")
		return true
	})
	code := shutdownRun(newTestLogger(&logs),
		&fakeShutdownServer{},
		serveErr,
		time.Second,
		func() bool { return cleanupAll(approval, ownership) },
		time.Now(),
	)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d; logs: %s", code, exitOK, logs.String())
	}
	text := logs.String()
	approvalIndex := strings.Index(text, "approval-cleanup-complete")
	ownershipIndex := strings.Index(text, "ownership-cleanup-complete")
	summaryIndex := strings.Index(text, `"event":"shutdown_summary"`)
	if approvalIndex < 0 || ownershipIndex < 0 || summaryIndex < 0 {
		t.Fatalf("logs missing cleanup markers or shutdown summary: %s", text)
	}
	if !(approvalIndex < ownershipIndex && ownershipIndex < summaryIndex) {
		t.Fatalf("cleanup and summary ordering is wrong: %s", text)
	}
	entries := logEntries(t, text, "shutdown_summary")
	if len(entries) != 1 {
		t.Fatalf("shutdown summaries = %d, want 1", len(entries))
	}
	requireSummary(t, entries[0], "shutdown_summary", "success", "signal")
	if duration, ok := entries[0]["duration_ms"].(float64); !ok || duration < 35 {
		t.Fatalf("duration_ms = %v, want at least 35 to include both cleanups", entries[0]["duration_ms"])
	}
}
