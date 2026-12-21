package api

import (
	"context"
	"log/slog"
	"net/http"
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

// Health serves the liveness and readiness endpoints. Readiness requires
// startup completion and every registered dependency check to succeed.
type Health struct {
	ready  atomic.Bool
	checks []namedReadinessCheck
	logger *slog.Logger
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
}

// SetReady marks the service ready or not ready. It is safe for concurrent use.
func (h *Health) SetReady(ready bool) { h.ready.Store(ready) }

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
	if !h.ready.Load() {
		writeJSON(w, http.StatusServiceUnavailable, statusBody{Status: "not_ready"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), readinessCheckTimeout)
	defer cancel()
	for _, check := range h.checks {
		if err := check.check(ctx); err != nil {
			// Dependency names are fixed by startup code. Arbitrary error text
			// may contain connection details, so it is never logged.
			h.logger.Warn("readiness check failed",
				"request_id", RequestIDFromContext(r.Context()),
				"dependency", check.name,
			)
			writeJSON(w, http.StatusServiceUnavailable, statusBody{Status: "not_ready"})
			return
		}
	}
	writeJSON(w, http.StatusOK, statusBody{Status: "ready"})
}
