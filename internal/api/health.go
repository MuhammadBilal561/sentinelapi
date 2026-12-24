package api

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// readinessCheckTimeout bounds how long all dependency checks may take.
const readinessCheckTimeout = 2 * time.Second

// ReadinessCheck is a dependency probe. /readyz reports not ready if any
// registered check returns an error. A check must respect context cancellation
// and return sanitized errors because its error text is never logged.
type ReadinessCheck func(ctx context.Context) error

type namedReadinessCheck struct {
	name  string
	check ReadinessCheck
}

type dependencyReadiness uint8

const (
	dependencyUnknown dependencyReadiness = iota
	dependencyHealthy
	dependencyUnhealthy
)

type readinessCause uint8

const (
	readinessCauseStartup readinessCause = iota
	readinessCauseDependencyFailure
	readinessCauseShutdown
)

type dependencyObservation struct {
	index   int
	healthy bool
}

// Health serves the liveness and readiness endpoints. Readiness requires
// startup completion and every registered dependency check to succeed.
type Health struct {
	ready  atomic.Bool
	checks []namedReadinessCheck
	logger *slog.Logger

	// mu protects transition state. It is never held while a dependency check
	// runs. checks and the length of dependencyStates are fixed during startup
	// by the AddCheck contract.
	mu               sync.Mutex
	generation       uint64
	dependencyStates []dependencyReadiness
	effectiveReady   bool
	unreadyCause     readinessCause
}

// NewHealth returns a Health that starts not ready. Call SetReady(true) once
// startup has completed. Optional checks run on every /readyz request.
func NewHealth(logger *slog.Logger, checks ...ReadinessCheck) *Health {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	h := &Health{logger: logger}
	for _, check := range checks {
		h.checks = append(h.checks, namedReadinessCheck{name: "dependency", check: check})
		h.dependencyStates = append(h.dependencyStates, dependencyUnknown)
	}
	return h
}

// AddCheck registers a named dependency check. Call it during startup before
// the server begins serving.
func (h *Health) AddCheck(name string, check ReadinessCheck) {
	if h == nil || check == nil {
		return
	}
	if name == "" {
		name = "dependency"
	}
	h.checks = append(h.checks, namedReadinessCheck{name: name, check: check})
	h.dependencyStates = append(h.dependencyStates, dependencyUnknown)
}

// SetReady marks the service ready or not ready. It is safe for concurrent use.
func (h *Health) SetReady(ready bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.ready.Load() == ready {
		return
	}
	h.ready.Store(ready)
	h.generation++

	if !ready {
		h.unreadyCause = readinessCauseShutdown
		if h.effectiveReady {
			h.effectiveReady = false
			h.logAggregateLocked("not_ready", "shutdown", "")
		}
		return
	}

	// A gate opened for the first time (or reopened after shutdown) cannot
	// assume observations from an earlier lifecycle are still current.
	for i := range h.dependencyStates {
		h.dependencyStates[i] = dependencyUnknown
	}
	h.effectiveReady = false
	h.unreadyCause = readinessCauseStartup
	if len(h.checks) == 0 {
		h.effectiveReady = true
		h.logAggregateLocked("ready", "startup_complete", "")
	}
}

type statusBody struct {
	Status string `json:"status"`
}

// Liveness reports that the process is up and able to serve a request. It
// deliberately checks nothing else.
func (h *Health) Liveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, statusBody{Status: "ok"})
}

// Readiness reports whether the service should receive traffic.
func (h *Health) Readiness(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if !h.ready.Load() {
		h.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, statusBody{Status: "not_ready"})
		return
	}
	generation := h.generation
	h.mu.Unlock()

	requestID := RequestIDFromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), readinessCheckTimeout)
	defer cancel()

	observations := make([]dependencyObservation, 0, len(h.checks))
	for i, check := range h.checks {
		err := check.check(ctx)
		if err != nil {
			// A canceled caller did not observe a dependency failure. Preserve
			// the 503 response without changing readiness transition state.
			if r.Context().Err() != nil {
				writeJSON(w, http.StatusServiceUnavailable, statusBody{Status: "not_ready"})
				return
			}
			observations = append(observations, dependencyObservation{index: i, healthy: false})
			// Dependency names are fixed by startup code. Arbitrary error text
			// may contain connection details, so it is never logged.
			h.applyObservations(generation, observations, requestID)
			writeJSON(w, http.StatusServiceUnavailable, statusBody{Status: "not_ready"})
			return
		}
		observations = append(observations, dependencyObservation{index: i, healthy: true})
	}
	h.applyObservations(generation, observations, requestID)
	writeJSON(w, http.StatusOK, statusBody{Status: "ready"})
}

// applyObservations records the checks this request actually ran, in order.
// It drops stale results if shutdown or a new readiness lifecycle happened
// while the checks were in flight.
func (h *Health) applyObservations(
	generation uint64,
	observations []dependencyObservation,
	requestID string,
) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.generation != generation || !h.ready.Load() {
		return
	}

	sawFailure := false
	for _, observation := range observations {
		state := &h.dependencyStates[observation.index]
		name := h.checks[observation.index].name
		if observation.healthy {
			switch *state {
			case dependencyUnhealthy:
				*state = dependencyHealthy
				h.logDependencyLocked("healthy", name, requestID)
			case dependencyUnknown:
				// An initial healthy observation is not a transition.
				*state = dependencyHealthy
			}
			continue
		}

		sawFailure = true
		if *state != dependencyUnhealthy {
			*state = dependencyUnhealthy
			h.logDependencyLocked("unhealthy", name, requestID)
		}
	}

	allHealthy := true
	for _, state := range h.dependencyStates {
		if state != dependencyHealthy {
			allHealthy = false
			break
		}
	}

	if allHealthy {
		if h.effectiveReady {
			return
		}
		h.effectiveReady = true
		reason := "startup_complete"
		if h.unreadyCause == readinessCauseDependencyFailure {
			reason = "dependency_recovery"
		}
		h.logAggregateLocked("ready", reason, requestID)
		return
	}

	if sawFailure {
		h.unreadyCause = readinessCauseDependencyFailure
	}
	if h.effectiveReady {
		h.effectiveReady = false
		h.unreadyCause = readinessCauseDependencyFailure
		h.logAggregateLocked("not_ready", "dependency_failure", requestID)
	}
}

func (h *Health) logAggregateLocked(outcome, reason, requestID string) {
	if h.logger == nil {
		return
	}
	attrs := []any{
		"event", "readiness_transition",
		"outcome", outcome,
		"reason", reason,
	}
	if requestID != "" {
		attrs = append(attrs, "request_id", requestID)
	}
	if outcome == "ready" {
		h.logger.Info("readiness transition", attrs...)
		return
	}
	h.logger.Warn("readiness transition", attrs...)
}

func (h *Health) logDependencyLocked(outcome, dependency, requestID string) {
	if h.logger == nil {
		return
	}
	attrs := []any{
		"event", "readiness_dependency_transition",
		"outcome", outcome,
		"dependency", dependency,
	}
	if requestID != "" {
		attrs = append(attrs, "request_id", requestID)
	}
	if outcome == "healthy" {
		h.logger.Info("readiness dependency transition", attrs...)
		return
	}
	h.logger.Warn("readiness dependency transition", attrs...)
}
