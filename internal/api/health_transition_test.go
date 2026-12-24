package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func readinessLogEntries(t *testing.T, logs, event string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		if entry["event"] != event {
			continue
		}
		allowed := map[string]bool{
			"time": true, "level": true, "msg": true,
			"event": true, "outcome": true, "request_id": true,
		}
		switch event {
		case "readiness_transition":
			allowed["reason"] = true
		case "readiness_dependency_transition":
			allowed["dependency"] = true
		default:
			t.Fatalf("unexpected readiness event %q in %s", event, logs)
		}
		for field := range entry {
			if !allowed[field] {
				t.Errorf("%s logged unexpected field %q: %v", event, field, entry)
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

func requireRequestIDField(t *testing.T, entry map[string]any, want string) {
	t.Helper()
	got, present := entry["request_id"]
	if want == "" {
		if present {
			t.Fatalf("event should not carry request_id: %v", entry)
		}
		return
	}
	if !present || got != want {
		t.Fatalf("request_id = %v, want %q: %v", got, want, entry)
	}
}

func requireAggregateTransition(t *testing.T, entry map[string]any, outcome, reason, requestID string) {
	t.Helper()
	wantLevel := "INFO"
	if outcome == "not_ready" {
		wantLevel = "WARN"
	}
	if entry["msg"] != "readiness transition" ||
		entry["event"] != "readiness_transition" ||
		entry["level"] != wantLevel ||
		entry["outcome"] != outcome {
		t.Fatalf("aggregate transition = %v, want level %q outcome %q", entry, wantLevel, outcome)
	}
	if entry["reason"] != reason {
		t.Fatalf("aggregate reason = %v, want %q: %v", entry["reason"], reason, entry)
	}
	requireRequestIDField(t, entry, requestID)
}

func requireDependencyTransition(t *testing.T, entry map[string]any, outcome, dependency, requestID string) {
	t.Helper()
	wantLevel := "INFO"
	if outcome == "unhealthy" {
		wantLevel = "WARN"
	}
	if entry["msg"] != "readiness dependency transition" ||
		entry["event"] != "readiness_dependency_transition" ||
		entry["level"] != wantLevel ||
		entry["outcome"] != outcome {
		t.Fatalf("dependency transition = %v, want level %q outcome %q", entry, wantLevel, outcome)
	}
	if entry["dependency"] != dependency {
		t.Fatalf("dependency = %v, want %q: %v", entry["dependency"], dependency, entry)
	}
	requireRequestIDField(t, entry, requestID)
}

func requireNoReadinessTransitions(t *testing.T, logs, context string) {
	t.Helper()
	if entries := readinessLogEntries(t, logs, "readiness_transition"); len(entries) != 0 {
		t.Fatalf("%s emitted aggregate readiness transitions: %s", context, logs)
	}
	if entries := readinessLogEntries(t, logs, "readiness_dependency_transition"); len(entries) != 0 {
		t.Fatalf("%s emitted dependency readiness transitions: %s", context, logs)
	}
}

func requireReadyz(t *testing.T, rec *httptest.ResponseRecorder, wantCode int, wantStatus string) {
	t.Helper()
	if rec.Code != wantCode {
		t.Fatalf("status = %d, want %d", rec.Code, wantCode)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	wantBody := `{"status":"` + wantStatus + `"}`
	if got := strings.TrimSpace(rec.Body.String()); got != wantBody {
		t.Fatalf("body = %q, want %q", got, wantBody)
	}
}

func doReadyzRequest(t *testing.T, handler http.Handler) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec := do(handler, http.MethodGet, "/readyz")
	id := rec.Header().Get(RequestIDHeader)
	if !requestIDPattern.MatchString(id) {
		t.Fatalf("request ID %q does not match %s", id, requestIDPattern)
	}
	return rec, id
}

func TestReadinessStartupWithNoDependencies(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	health := NewHealth(logger)

	health.SetReady(false)
	health.SetReady(true)
	health.SetReady(true)

	entries := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(entries) != 1 {
		t.Fatalf("startup transitions = %d, want 1: %s", len(entries), logs.String())
	}
	requireAggregateTransition(t, entries[0], "ready", "startup_complete", "")
	if deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition"); len(deps) != 0 {
		t.Fatalf("startup dependency transitions = %d, want 0", len(deps))
	}

	handler := NewHandler(Options{Logger: logger, Health: health})
	for range 2 {
		rec, _ := doReadyzRequest(t, handler)
		requireReadyz(t, rec, http.StatusOK, "ready")
	}
	if got := len(readinessLogEntries(t, logs.String(), "readiness_transition")); got != 1 {
		t.Fatalf("repeated ready probes emitted transitions: %d, want 1", got)
	}
}

func TestReadinessStartupWithDependencies(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	calls := 0
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		calls++
		return nil
	})
	health.SetReady(true)

	if entries := readinessLogEntries(t, logs.String(), "readiness_transition"); len(entries) != 0 {
		t.Fatalf("SetReady(true) reported ready before a dependency probe: %s", logs.String())
	}

	handler := NewHandler(Options{Logger: logger, Health: health})
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	if calls != 1 {
		t.Fatalf("check calls = %d, want 1", calls)
	}
	entries := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(entries) != 1 {
		t.Fatalf("startup transitions = %d, want 1: %s", len(entries), logs.String())
	}
	requireAggregateTransition(t, entries[0], "ready", "startup_complete", id)
	if deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition"); len(deps) != 0 {
		t.Fatalf("initial healthy observation emitted dependency transitions: %s", logs.String())
	}

	for range 2 {
		rec, _ := doReadyzRequest(t, handler)
		requireReadyz(t, rec, http.StatusOK, "ready")
	}
	if calls != 3 {
		t.Fatalf("check calls = %d, want 3", calls)
	}
	if got := len(readinessLogEntries(t, logs.String(), "readiness_transition")); got != 1 {
		t.Fatalf("repeated ready probes emitted transitions: %d, want 1", got)
	}
	if deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition"); len(deps) != 0 {
		t.Fatalf("repeated healthy probes emitted dependency transitions: %s", logs.String())
	}
}

func TestReadinessFailureRecoveryAndDuplicateSuppression(t *testing.T) {
	const secretCause = `postgres://runtime:super-secret@10.0.0.5:5432/audit: relation "audit_events" does not exist`
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	fail := false
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		if fail {
			return errors.New(secretCause)
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	fail = true
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if strings.Contains(rec.Body.String(), "super-secret") {
		t.Fatalf("response leaked dependency error: %q", rec.Body.String())
	}
	if strings.Contains(logs.String(), "super-secret") ||
		strings.Contains(logs.String(), "audit_events") ||
		strings.Contains(logs.String(), "readiness check failed") {
		t.Fatalf("failure logs leaked error detail or used the old per-request event: %s", logs.String())
	}
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("failure transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)
	depIndex := strings.Index(logs.String(), `"event":"readiness_dependency_transition"`)
	aggIndex := strings.Index(logs.String(), `"event":"readiness_transition"`)
	if depIndex < 0 || aggIndex < 0 || depIndex > aggIndex {
		t.Fatalf("dependency transition should precede aggregate transition: %s", logs.String())
	}

	for range 2 {
		logs.Reset()
		rec, _ := doReadyzRequest(t, handler)
		requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
		if len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 ||
			len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 {
			t.Fatalf("unchanged unhealthy probe emitted transitions: %s", logs.String())
		}
	}

	logs.Reset()
	fail = false
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("recovery transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", id)
	depIndex = strings.Index(logs.String(), `"event":"readiness_dependency_transition"`)
	aggIndex = strings.Index(logs.String(), `"event":"readiness_transition"`)
	if depIndex < 0 || aggIndex < 0 || depIndex > aggIndex {
		t.Fatalf("recovery dependency transition should precede aggregate transition: %s", logs.String())
	}

	for range 2 {
		logs.Reset()
		rec, _ := doReadyzRequest(t, handler)
		requireReadyz(t, rec, http.StatusOK, "ready")
		if len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 ||
			len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 {
			t.Fatalf("unchanged healthy probe emitted transitions: %s", logs.String())
		}
	}
}

func TestReadinessStartupFailureRecoversToReady(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	fail := true
	health := NewHealth(logger)
	health.AddCheck("resource_ownership_postgres", func(context.Context) error {
		if fail {
			return errors.New("ownership database unavailable")
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 0 {
		t.Fatalf("startup failure transitions = %d dependency, %d aggregate; want 1 and 0: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "resource_ownership_postgres", id)

	logs.Reset()
	fail = false
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("startup recovery transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "resource_ownership_postgres", id)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", id)
}

func TestReadinessMultipleDependenciesAndShortCircuit(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	failOwnership, failAudit := false, false
	ownershipCalls, auditCalls := 0, 0
	health := NewHealth(logger)
	health.AddCheck("resource_ownership_postgres", func(context.Context) error {
		ownershipCalls++
		if failOwnership {
			return errors.New("ownership secret detail")
		}
		return nil
	})
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		auditCalls++
		if failAudit {
			return errors.New("audit secret detail")
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	// Initial startup: both checks run in registration order and the initial
	// unknown-to-healthy observations emit no dependency transitions.
	rec, _ := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	if ownershipCalls != 1 || auditCalls != 1 {
		t.Fatalf("initial calls = %d, %d; want 1, 1", ownershipCalls, auditCalls)
	}
	if got := len(readinessLogEntries(t, logs.String(), "readiness_transition")); got != 1 {
		t.Fatalf("initial aggregate transitions = %d, want 1", got)
	}
	if got := len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")); got != 0 {
		t.Fatalf("initial dependency transitions = %d, want 0", got)
	}
	logs.Reset()

	// Audit fails while ownership is healthy.
	failAudit = true
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if ownershipCalls != 2 || auditCalls != 2 {
		t.Fatalf("audit failure calls = %d, %d; want 2, 2", ownershipCalls, auditCalls)
	}
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("audit failure transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)
	if strings.Contains(logs.String(), "audit secret detail") {
		t.Fatalf("audit error leaked into logs: %s", logs.String())
	}
	logs.Reset()

	// Both fail: ownership short-circuits, so audit is not run at all and its
	// already-unhealthy state is unchanged.
	failOwnership = true
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if ownershipCalls != 3 || auditCalls != 2 {
		t.Fatalf("short-circuit calls = %d, %d; want 3, 2", ownershipCalls, auditCalls)
	}
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	if len(deps) != 1 || len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 {
		t.Fatalf("short-circuited failure emitted unexpected transitions: %s", logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "resource_ownership_postgres", id)
	if strings.Contains(logs.String(), "ownership secret detail") {
		t.Fatalf("ownership error leaked into logs: %s", logs.String())
	}
	logs.Reset()

	// Ownership recovers while audit is still unhealthy: only ownership's
	// recovery is logged, and aggregate readiness stays not-ready.
	failOwnership = false
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if ownershipCalls != 4 || auditCalls != 3 {
		t.Fatalf("partial recovery calls = %d, %d; want 4, 3", ownershipCalls, auditCalls)
	}
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	if len(deps) != 1 || len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 {
		t.Fatalf("partial recovery transitions = %d dependency, %d aggregate; want 1 and 0: %s",
			len(deps), len(readinessLogEntries(t, logs.String(), "readiness_transition")), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "resource_ownership_postgres", id)
	logs.Reset()

	// Audit recovers last: that emits the dependency recovery and returns the
	// aggregate readiness state to ready.
	failAudit = false
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	if ownershipCalls != 5 || auditCalls != 4 {
		t.Fatalf("full recovery calls = %d, %d; want 5, 4", ownershipCalls, auditCalls)
	}
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("full recovery transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", id)
}

func TestReadinessCallerCancellationDoesNotEmitTransition(t *testing.T) {
	const secretError = "caller cancellation secret detail"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var mode atomic.Int32
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(ctx context.Context) error {
		if mode.Load() == 1 {
			<-ctx.Done()
			return errors.New(secretError + ": " + ctx.Err().Error())
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	mode.Store(1)
	parent, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(parent)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 ||
		len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 {
		t.Fatalf("caller cancellation emitted readiness transitions: %s", logs.String())
	}
	if strings.Contains(logs.String(), secretError) {
		t.Fatalf("caller cancellation error leaked into logs: %s", logs.String())
	}

	logs.Reset()
	mode.Store(0)
	rec2, _ := doReadyzRequest(t, handler)
	requireReadyz(t, rec2, http.StatusOK, "ready")
	if len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 ||
		len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 {
		t.Fatalf("recovery after caller cancellation emitted transitions despite unchanged state: %s", logs.String())
	}
}

func TestReadinessInternalTimeoutRecordsFailure(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var block atomic.Bool
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(ctx context.Context) error {
		if block.Load() {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	block.Store(true)
	start := time.Now()
	rec, id := doReadyzRequest(t, handler)
	elapsed := time.Since(start)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if elapsed < readinessCheckTimeout {
		t.Fatalf("readiness timeout returned after %s, want at least %s", elapsed, readinessCheckTimeout)
	}
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("timeout transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)
	if strings.Contains(logs.String(), "deadline exceeded") {
		t.Fatalf("raw timeout error leaked into logs: %s", logs.String())
	}

	logs.Reset()
	block.Store(false)
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("recovery after timeout transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", id)
}

func TestReadinessShutdownTransitionAndDuplicateSetReady(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	health := NewHealth(logger)

	health.SetReady(false)
	health.SetReady(true)
	health.SetReady(true)
	health.SetReady(false)
	health.SetReady(false)

	entries := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(entries) != 2 {
		t.Fatalf("lifecycle transitions = %d, want 2: %s", len(entries), logs.String())
	}
	requireAggregateTransition(t, entries[0], "ready", "startup_complete", "")
	requireAggregateTransition(t, entries[1], "not_ready", "shutdown", "")

	handler := NewHandler(Options{Logger: logger, Health: health})
	rec, _ := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	if rec := do(handler, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200 while shutting down", rec.Code)
	}
	if got := len(readinessLogEntries(t, logs.String(), "readiness_transition")); got != 2 {
		t.Fatalf("post-shutdown probes emitted readiness transitions: %d, want 2", got)
	}
}

func TestReadinessConcurrentObserversEmitOneTransitionEach(t *testing.T) {
	const secretError = "concurrent secret database error"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var phase atomic.Int32
	failedEntered := make(chan struct{}, 2)
	failedRelease := make(chan struct{})
	recoveredEntered := make(chan struct{}, 2)
	recoveredRelease := make(chan struct{})
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		switch phase.Load() {
		case 1:
			failedEntered <- struct{}{}
			<-failedRelease
			return errors.New(secretError)
		case 2:
			recoveredEntered <- struct{}{}
			<-recoveredRelease
			return nil
		default:
			return nil
		}
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	waitSignal := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
		}
	}
	runTwo := func() <-chan *httptest.ResponseRecorder {
		results := make(chan *httptest.ResponseRecorder, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		for range 2 {
			go func() {
				defer wg.Done()
				results <- do(handler, http.MethodGet, "/readyz")
			}()
		}
		go func() {
			wg.Wait()
			close(results)
		}()
		return results
	}
	collect := func(results <-chan *httptest.ResponseRecorder) []*httptest.ResponseRecorder {
		t.Helper()
		var recs []*httptest.ResponseRecorder
		for rec := range results {
			recs = append(recs, rec)
		}
		if len(recs) != 2 {
			t.Fatalf("concurrent responses = %d, want 2", len(recs))
		}
		return recs
	}
	requestIDs := func(recs []*httptest.ResponseRecorder) map[string]bool {
		ids := make(map[string]bool, len(recs))
		for _, rec := range recs {
			id := rec.Header().Get(RequestIDHeader)
			if !requestIDPattern.MatchString(id) {
				t.Fatalf("request ID %q does not match %s", id, requestIDPattern)
			}
			if ids[id] {
				t.Fatalf("duplicate request ID %q", id)
			}
			ids[id] = true
		}
		return ids
	}

	phase.Store(1)
	results := runTwo()
	waitSignal(failedEntered, "first failed check")
	waitSignal(failedEntered, "second failed check")
	close(failedRelease)
	recs := collect(results)
	ids := requestIDs(recs)
	for _, rec := range recs {
		requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	}
	if strings.Contains(logs.String(), secretError) {
		t.Fatalf("concurrent error leaked into logs: %s", logs.String())
	}
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("concurrent failure transitions = %d dependency, %d aggregate; want 1 each: %s",
			len(deps), len(aggs), logs.String())
	}
	winnerID, _ := deps[0]["request_id"].(string)
	if !ids[winnerID] {
		t.Fatalf("failure transition request_id %q is not one of the responses: %v", winnerID, ids)
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", winnerID)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", winnerID)

	logs.Reset()
	phase.Store(2)
	results = runTwo()
	waitSignal(recoveredEntered, "first recovered check")
	waitSignal(recoveredEntered, "second recovered check")
	close(recoveredRelease)
	recs = collect(results)
	ids = requestIDs(recs)
	for _, rec := range recs {
		requireReadyz(t, rec, http.StatusOK, "ready")
	}
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("concurrent recovery transitions = %d dependency, %d aggregate; want 1 each: %s",
			len(deps), len(aggs), logs.String())
	}
	winnerID, _ = deps[0]["request_id"].(string)
	if !ids[winnerID] {
		t.Fatalf("recovery transition request_id %q is not one of the responses: %v", winnerID, ids)
	}
	requireDependencyTransition(t, deps[0], "healthy", "approval_audit_postgres", winnerID)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", winnerID)
}

func TestReadinessInFlightProbeDoesNotLogAfterShutdown(t *testing.T) {
	const secretError = "late in-flight check secret detail"
	for _, tc := range []struct {
		name       string
		failLate   bool
		wantCode   int
		wantStatus string
	}{
		{name: "late success", failLate: false, wantCode: http.StatusOK, wantStatus: "ready"},
		{name: "late failure", failLate: true, wantCode: http.StatusServiceUnavailable, wantStatus: "not_ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			var block atomic.Bool
			var failLate atomic.Bool
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			health := NewHealth(logger)
			health.AddCheck("approval_audit_postgres", func(context.Context) error {
				if block.Load() {
					entered <- struct{}{}
					<-release
					if failLate.Load() {
						return errors.New(secretError)
					}
				}
				return nil
			})
			health.SetReady(true)
			handler := NewHandler(Options{Logger: logger, Health: health})

			if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
				t.Fatalf("initial readyz status = %d, want 200", rec.Code)
			}
			logs.Reset()

			block.Store(true)
			failLate.Store(tc.failLate)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- do(handler, http.MethodGet, "/readyz")
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for in-flight check")
			}

			health.SetReady(false)
			shutdownAgg := readinessLogEntries(t, logs.String(), "readiness_transition")
			if len(shutdownAgg) != 1 {
				t.Fatalf("shutdown aggregate transitions = %d, want 1: %s", len(shutdownAgg), logs.String())
			}
			requireAggregateTransition(t, shutdownAgg[0], "not_ready", "shutdown", "")
			logs.Reset()

			close(release)
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for in-flight readyz")
			}
			requireReadyz(t, rec, tc.wantCode, tc.wantStatus)
			if len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 ||
				len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 {
				t.Fatalf("stale in-flight probe emitted transitions after shutdown: %s", logs.String())
			}
			if strings.Contains(logs.String(), secretError) {
				t.Fatalf("stale probe error leaked into logs: %s", logs.String())
			}

			logs.Reset()
			rec, _ = doReadyzRequest(t, handler)
			requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
			if len(readinessLogEntries(t, logs.String(), "readiness_transition")) != 0 ||
				len(readinessLogEntries(t, logs.String(), "readiness_dependency_transition")) != 0 {
				t.Fatalf("post-shutdown probe emitted transitions: %s", logs.String())
			}
		})
	}
}

func TestReadinessGateReopenResetsDependencyObservations(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	fail := false
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		if fail {
			return errors.New("dependency unavailable during reopened lifecycle")
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	fail = true
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("failure transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)

	logs.Reset()
	health.SetReady(false)
	requireNoReadinessTransitions(t, logs.String(), "shutdown of already unready service")
	health.SetReady(true)
	requireNoReadinessTransitions(t, logs.String(), "gate reopen before a probe")

	logs.Reset()
	fail = false
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 0 {
		t.Fatalf("post-reopen probe reported dependency transitions from reset state: %s", logs.String())
	}
	if len(aggs) != 1 {
		t.Fatalf("post-reopen aggregate transitions = %d, want 1: %s", len(aggs), logs.String())
	}
	requireAggregateTransition(t, aggs[0], "ready", "startup_complete", id)

	logs.Reset()
	rec, _ = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	requireNoReadinessTransitions(t, logs.String(), "repeated post-reopen ready probe")
}

func TestReadinessStaleInFlightProbeAcrossShutdownAndReopen(t *testing.T) {
	const secretError = "stale in-flight check secret after reopen"
	for _, tc := range []struct {
		name       string
		failLate   bool
		wantCode   int
		wantStatus string
	}{
		{name: "late success", failLate: false, wantCode: http.StatusOK, wantStatus: "ready"},
		{name: "late failure", failLate: true, wantCode: http.StatusServiceUnavailable, wantStatus: "not_ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			var block atomic.Bool
			var failLate atomic.Bool
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			health := NewHealth(logger)
			health.AddCheck("approval_audit_postgres", func(context.Context) error {
				if block.Load() {
					entered <- struct{}{}
					<-release
					if failLate.Load() {
						return errors.New(secretError)
					}
				}
				return nil
			})
			health.SetReady(true)
			handler := NewHandler(Options{Logger: logger, Health: health})

			if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
				t.Fatalf("initial readyz status = %d, want 200", rec.Code)
			}
			logs.Reset()

			block.Store(true)
			failLate.Store(tc.failLate)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				done <- do(handler, http.MethodGet, "/readyz")
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for in-flight check")
			}

			health.SetReady(false)
			shutdownAgg := readinessLogEntries(t, logs.String(), "readiness_transition")
			if len(shutdownAgg) != 1 {
				t.Fatalf("shutdown aggregate transitions = %d, want 1: %s", len(shutdownAgg), logs.String())
			}
			requireAggregateTransition(t, shutdownAgg[0], "not_ready", "shutdown", "")

			health.SetReady(true)
			if entries := readinessLogEntries(t, logs.String(), "readiness_transition"); len(entries) != 1 {
				t.Fatalf("gate reopen emitted aggregate transitions before a probe: %s", logs.String())
			}
			logs.Reset()

			close(release)
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for stale in-flight readyz")
			}
			requireReadyz(t, rec, tc.wantCode, tc.wantStatus)
			requireNoReadinessTransitions(t, logs.String(), "stale in-flight probe across shutdown and reopen")
			if strings.Contains(logs.String(), secretError) {
				t.Fatalf("stale probe error leaked into logs: %s", logs.String())
			}

			logs.Reset()
			block.Store(false)
			rec, id := doReadyzRequest(t, handler)
			requireReadyz(t, rec, http.StatusOK, "ready")
			deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
			aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
			if len(deps) != 0 || len(aggs) != 1 {
				t.Fatalf("post-reopen probe transitions = %d dependency, %d aggregate; want 0 and 1: %s",
					len(deps), len(aggs), logs.String())
			}
			requireAggregateTransition(t, aggs[0], "ready", "startup_complete", id)
		})
	}
}

func TestReadinessShutdownWhileUnreadyDoesNotDuplicateNotReady(t *testing.T) {
	const secretError = "dependency failure before draining"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	fail := false
	health := NewHealth(logger)
	health.AddCheck("approval_audit_postgres", func(context.Context) error {
		if fail {
			return errors.New(secretError)
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	fail = true
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("failure transitions = %d dependency, %d aggregate; want 1 each: %s", len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "approval_audit_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)
	if strings.Contains(logs.String(), secretError) {
		t.Fatalf("dependency error leaked into logs: %s", logs.String())
	}

	logs.Reset()
	health.SetReady(false)
	requireNoReadinessTransitions(t, logs.String(), "shutdown while already effectively unready")
	health.SetReady(false)
	rec, _ = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	requireNoReadinessTransitions(t, logs.String(), "duplicate shutdown and post-shutdown probe")
}

func TestReadinessCallerCancellationDiscardsPartialObservations(t *testing.T) {
	const secretError = "partial cancellation secret detail"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var mode atomic.Int32
	secondEntered := make(chan struct{}, 1)
	firstEntered := make(chan struct{}, 1)
	health := NewHealth(logger)
	health.AddCheck("resource_ownership_postgres", func(ctx context.Context) error {
		switch mode.Load() {
		case 1:
			return errors.New(secretError)
		case 3:
			firstEntered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		default:
			return nil
		}
	})
	health.AddCheck("approval_audit_postgres", func(ctx context.Context) error {
		if mode.Load() == 2 {
			secondEntered <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	health.SetReady(true)
	handler := NewHandler(Options{Logger: logger, Health: health})

	if rec, _ := doReadyzRequest(t, handler); rec.Code != http.StatusOK {
		t.Fatalf("initial readyz status = %d, want 200", rec.Code)
	}
	logs.Reset()

	mode.Store(1)
	rec, id := doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	deps := readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs := readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("initial failure transitions = %d dependency, %d aggregate; want 1 each: %s",
			len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "unhealthy", "resource_ownership_postgres", id)
	requireAggregateTransition(t, aggs[0], "not_ready", "dependency_failure", id)

	cancelReadyz := func(entered <-chan struct{}, what string) *httptest.ResponseRecorder {
		t.Helper()
		parent, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(parent)
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			handler.ServeHTTP(rec, req)
			close(done)
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for canceled readyz request while %s", what)
		}
		return rec
	}

	logs.Reset()
	mode.Store(2)
	rec = cancelReadyz(secondEntered, "second dependency to block")
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	requireNoReadinessTransitions(t, logs.String(), "caller cancellation after first dependency succeeded")
	if strings.Contains(logs.String(), secretError) {
		t.Fatalf("canceled probe error leaked into logs: %s", logs.String())
	}

	logs.Reset()
	mode.Store(1)
	rec, _ = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	requireNoReadinessTransitions(t, logs.String(), "probe after canceled partial observations")

	logs.Reset()
	mode.Store(3)
	rec = cancelReadyz(firstEntered, "already unhealthy dependency to block")
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	requireNoReadinessTransitions(t, logs.String(), "caller cancellation while dependency already unhealthy")

	logs.Reset()
	mode.Store(1)
	rec, _ = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusServiceUnavailable, "not_ready")
	requireNoReadinessTransitions(t, logs.String(), "probe after cancellation while already unhealthy")

	logs.Reset()
	mode.Store(0)
	rec, id = doReadyzRequest(t, handler)
	requireReadyz(t, rec, http.StatusOK, "ready")
	deps = readinessLogEntries(t, logs.String(), "readiness_dependency_transition")
	aggs = readinessLogEntries(t, logs.String(), "readiness_transition")
	if len(deps) != 1 || len(aggs) != 1 {
		t.Fatalf("recovery transitions = %d dependency, %d aggregate; want 1 each: %s",
			len(deps), len(aggs), logs.String())
	}
	requireDependencyTransition(t, deps[0], "healthy", "resource_ownership_postgres", id)
	requireAggregateTransition(t, aggs[0], "ready", "dependency_recovery", id)
}
