// Package api contains the HTTP layer: routing, middleware and handlers.
// It holds no business logic.
package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

type Governor interface {
	Evaluate(governance.EvaluateRequest) (governance.Evaluation, error)
	EvaluateContext(context.Context, governance.EvaluateRequest) (governance.Evaluation, error)
	Execute(context.Context, governance.ExecuteRequest) (governance.ExecuteResult, error)
}

// Options configures NewHandler.
type Options struct {
	// Logger receives access and panic logs. If nil, logs are discarded.
	Logger *slog.Logger
	// Health serves /healthz and /readyz. If nil, a Health that is never
	// ready is used.
	Health *Health
	// Registry holds the registered tools and their argument schemas. It is
	// immutable and safe for concurrent use. If nil, no tool is registered and
	// every well-formed tool call is answered with TOOL_UNKNOWN.
	Registry *registry.Registry
	// Authenticator verifies agent credentials on the tool-call routes. If nil,
	// no credential is valid and every tool call is answered with 401.
	Authenticator *authn.Authenticator
	// Authorizer holds each agent's allowed tools. If nil, no agent may use any
	// tool and every authenticated tool call is answered with 403.
	Authorizer *authz.Authorizer
	// Governor performs policy, approval, audit and execution. If nil, a
	// validated tool call is answered with 503.
	Governor Governor
	// Reviewers authenticates reviewers and enforces their agent/tool scopes.
	Reviewers *reviewers.Directory
	// Approvals backs the reviewer approval endpoints.
	Approvals *approval.Manager
}

// NewHandler returns the service's root handler with routing and middleware.
//
// Every route has a method-less fallback registered next to its method-specific
// pattern. The mux prefers the specific pattern, so the fallback only sees
// other methods and answers 405 in the JSON error format. The final "/"
// catch-all answers unknown paths with a JSON 404.
//
// Middleware order, outermost first: request ID, access log, panic recovery.
// Recovery sits inside the access log so a recovered panic is logged as a 500.
// The two tool-call routes are additionally wrapped in RequireAgent, so a
// request without a valid agent credential is refused before its body is read.
// Approval routes use the separate RequireReviewer middleware. The health
// endpoints stay unauthenticated, and so do the 404 and 405 fallbacks, which
// reveal nothing but the fixed route list.
func NewHandler(opts Options) http.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	health := opts.Health
	if health == nil {
		health = NewHealth(logger)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health.Liveness)
	mux.HandleFunc("/healthz", methodNotAllowed("GET, HEAD"))
	mux.HandleFunc("GET /readyz", health.Readiness)
	mux.HandleFunc("/readyz", methodNotAllowed("GET, HEAD"))

	requireAgent := RequireAgent(opts.Authenticator)
	mux.Handle("POST /v1/tool-calls/evaluate",
		requireAgent(toolCallHandler(kindEvaluate, opts.Registry, opts.Authorizer, opts.Governor, logger)))
	mux.HandleFunc("/v1/tool-calls/evaluate", methodNotAllowed("POST"))
	mux.Handle("POST /v1/tool-calls/execute",
		requireAgent(toolCallHandler(kindExecute, opts.Registry, opts.Authorizer, opts.Governor, logger)))
	mux.HandleFunc("/v1/tool-calls/execute", methodNotAllowed("POST"))

	var reviewerAuthenticator *reviewers.Authenticator
	var reviewerAuthorizer *reviewers.Authorizer
	if opts.Reviewers != nil {
		reviewerAuthenticator = opts.Reviewers.Authenticator()
		reviewerAuthorizer = opts.Reviewers.Authorizer()
	}
	requireReviewer := RequireReviewer(reviewerAuthenticator)
	approvals := &approvalHandlers{approvals: opts.Approvals, authz: reviewerAuthorizer}
	mux.Handle("GET /v1/approvals", requireReviewer(http.HandlerFunc(approvals.list)))
	mux.HandleFunc("/v1/approvals", methodNotAllowed("GET"))
	mux.Handle("GET /v1/approvals/{id}", requireReviewer(http.HandlerFunc(approvals.detail)))
	mux.HandleFunc("/v1/approvals/{id}", methodNotAllowed("GET"))
	mux.Handle("POST /v1/approvals/{id}/approve", requireReviewer(http.HandlerFunc(approvals.approve)))
	mux.HandleFunc("/v1/approvals/{id}/approve", methodNotAllowed("POST"))
	mux.Handle("POST /v1/approvals/{id}/reject", requireReviewer(http.HandlerFunc(approvals.reject)))
	mux.HandleFunc("/v1/approvals/{id}/reject", methodNotAllowed("POST"))

	mux.HandleFunc("/", notFound)

	var h http.Handler = mux
	h = Recover(logger)(h)
	h = AccessLog(logger)(h)
	h = RequestID(h)
	return h
}

// methodNotAllowed answers 405 with an Allow header and the JSON error format.
func methodNotAllowed(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		writeCode(w, r, CodeMethodNotAllowed)
	}
}

// notFound answers 404 in the JSON error format.
func notFound(w http.ResponseWriter, r *http.Request) {
	writeCode(w, r, CodeNotFound)
}
