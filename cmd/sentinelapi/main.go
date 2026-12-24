// Command sentinelapi runs the SentinelAPI HTTP service.
//
// The service loads the tool registry, agent configuration, tenant policy,
// reviewer configuration, mock executors, audit ledger and approval manager
// before it listens. Agents authenticate to tool-call routes; reviewers use a
// separate credential namespace for the approval routes. There is no TLS and
// no durable storage: run it on loopback only and treat all execution as
// simulated.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/agents"
	"github.com/MuhammadBilal561/sentinelapi/internal/api"
	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/config"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

const (
	auditCapacity    = 100_000
	approvalCapacity = 10_000
)

type readinessDependency struct {
	name  string
	check api.ReadinessCheck
}

const (
	exitOK      = 0
	exitRuntime = 1
	exitConfig  = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.LookupEnv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run starts the service and blocks until ctx is cancelled or the server
// fails. It returns the process exit code. Logs go to stdout; configuration
// errors, which occur before logging is set up, go to stderr.
func run(ctx context.Context, lookup config.LookupFunc, stdout, stderr io.Writer) int {
	startupStarted := time.Now()
	cfg, err := config.Load(lookup)
	if err != nil {
		fmt.Fprintf(stderr, "sentinelapi: invalid configuration:\n%v\n", err)
		return exitConfig
	}

	logger := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	// Load and compile the tool registry before anything listens. A registry
	// that fails to load is never served, not even in part. The error is
	// written for the operator and holds no request data.
	reg, err := registry.Load(cfg.ToolRegistryPath)
	if err != nil {
		logger.Error("cannot load tool registry", "path", cfg.ToolRegistryPath, "error", err.Error())
		return exitConfig
	}
	logger.Info("tool registry loaded", "path", cfg.ToolRegistryPath,
		"registry_version", reg.Version(), "tools", reg.Len())

	// Load the agents next. Every tool an agent is granted must exist in the
	// registry just loaded. The error names the file and the problem but never
	// repeats a credential or a hash.
	dir, err := agents.Load(cfg.AgentConfigPath, reg.Has)
	if err != nil {
		logger.Error("cannot load agent configuration", "path", cfg.AgentConfigPath, "error", err.Error())
		return exitConfig
	}
	logger.Info("agent configuration loaded", "path", cfg.AgentConfigPath,
		"agents", dir.Agents(), "keys", dir.Keys())

	pol, err := policy.Load(cfg.PolicyConfigPath, reg.Has)
	if err != nil {
		logger.Error("cannot load policy configuration", "path", cfg.PolicyConfigPath, "error", err.Error())
		return exitConfig
	}
	logger.Info("policy configuration loaded", "path", cfg.PolicyConfigPath,
		"policy_version", pol.Version(), "agents", pol.Agents(), "tool_mappings", pol.ToolMappings())

	reviewerDir, err := reviewers.Load(cfg.ReviewerConfigPath, dir.HasAgent, reg.Has)
	if err != nil {
		logger.Error("cannot load reviewer configuration", "path", cfg.ReviewerConfigPath, "error", err.Error())
		return exitConfig
	}
	for _, hash := range reviewerDir.KeyHashes() {
		if dir.HasKeyHash(hash) {
			logger.Error("reviewer configuration reuses an agent credential hash")
			return exitConfig
		}
	}
	logger.Info("reviewer configuration loaded", "path", cfg.ReviewerConfigPath,
		"reviewers", reviewerDir.Reviewers(), "keys", reviewerDir.Keys())

	var readinessDependencies []readinessDependency
	var resourceOwnership ownership.Provider
	var closeOwnership func() error
	cleanupOwnership := func() bool { return true }
	cleanupApprovalAudit := func() bool { return true }
	cleanupDurable := func() bool {
		return cleanupAll(cleanupApprovalAudit, cleanupOwnership)
	}
	defer cleanupDurable()
	switch ownership.Backend(cfg.ResourceOwnershipBackend) {
	case ownership.BackendStatic:
		staticProvider, err := ownership.Load(cfg.ResourceOwnershipPath)
		if err != nil {
			logger.Error("cannot load resource ownership configuration", "path", cfg.ResourceOwnershipPath, "error", err.Error())
			return exitConfig
		}
		resourceOwnership = staticProvider
		logger.Info("resource ownership configuration loaded", "backend", "static",
			"path", cfg.ResourceOwnershipPath, "resources", staticProvider.Len())
	case ownership.BackendPostgres:
		postgresProvider, err := ownership.OpenPostgres(ctx, ownership.PostgresConfig{
			DatabaseURL: cfg.ResourceOwnershipDatabaseURL,
		})
		if err != nil {
			logger.Error("cannot open resource ownership database", "error", err.Error())
			return exitConfig
		}
		resourceOwnership = postgresProvider
		closeOwnership = postgresProvider.Close
		readinessDependencies = append(readinessDependencies, readinessDependency{name: "resource_ownership_postgres", check: postgresProvider.PingContext})
		logger.Info("resource ownership database ready", "backend", "postgres")
	default:
		logger.Error("invalid resource ownership backend")
		return exitConfig
	}
	cleanupOwnership = onceCleanup(func() bool {
		if closeOwnership == nil {
			return true
		}
		return closePool(logger, "resource ownership", closeOwnership)
	})

	executors, err := executor.NewMockRegistry()
	if err != nil {
		logger.Error("cannot configure tool executors", "error", err.Error())
		return exitConfig
	}

	var ledger *audit.Ledger
	var approvals *approval.Manager
	switch cfg.ApprovalAuditBackend {
	case config.ApprovalAuditBackendMemory:
		ledger, err = audit.New(audit.Config{Capacity: auditCapacity})
		if err == nil {
			approvals, err = approval.New(approval.Config{Capacity: approvalCapacity, Audit: ledger})
		}
	case config.ApprovalAuditBackendPostgres:
		var store *persistence.Store
		var report persistence.StartupReport
		store, report, err = persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: cfg.ApprovalAuditDatabaseURL, QueryTimeout: cfg.ApprovalAuditQueryTimeout},
			persistence.PostgresStartupTimeouts{SchemaValidation: cfg.ApprovalAuditSchemaTimeout, AuditVerification: cfg.ApprovalAuditVerifyTimeout})
		if err != nil {
			logApprovalAuditStartupFailure(logger, err)
			return exitConfig
		}
		cleanupApprovalAudit = onceCleanup(func() bool {
			return closePool(logger, "approval/audit", store.Close)
		})
		ledger, err = audit.New(audit.Config{Backend: store})
		if err == nil {
			approvals, err = approval.New(approval.Config{Capacity: approvalCapacity, Audit: ledger, Store: store})
			readinessDependencies = append(readinessDependencies, readinessDependency{name: "approval_audit_postgres", check: store.PingContext})
		}
		if err == nil {
			logApprovalAuditStartupSuccess(logger, report)
		}
	default:
		err = fmt.Errorf("invalid approval/audit backend")
	}
	if err != nil {
		logger.Error("cannot configure approval/audit storage", "error", err.Error())
		return exitConfig
	}
	governor, err := governance.New(governance.Config{
		Registry:  reg,
		Policy:    pol,
		Approvals: approvals,
		Executors: executors,
		Ownership: resourceOwnership,
		Audit:     ledger,
	})
	if err != nil {
		logger.Error("cannot configure governance", "error", err.Error())
		return exitConfig
	}

	health := api.NewHealth(logger)
	for _, dependency := range readinessDependencies {
		health.AddCheck(dependency.name, dependency.check)
	}
	srv := &http.Server{
		Handler: api.NewHandler(api.Options{
			Logger:        logger,
			Health:        health,
			Registry:      reg,
			Authenticator: dir.Authenticator(),
			Authorizer:    dir.Authorizer(),
			Governor:      governor,
			Reviewers:     reviewerDir,
			Approvals:     approvals,
		}),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	// Bind first so an unusable address fails clearly before we report ready.
	ln, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		logger.Error("cannot listen", "addr", cfg.HTTPAddr, "error", err.Error())
		return exitRuntime
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	health.SetReady(true)
	logger.Info("server listening", "addr", ln.Addr().String(), "log_level", cfg.LogLevel.String())
	logger.Info("startup summary",
		"event", "startup_summary",
		"outcome", "success",
		"duration_ms", time.Since(startupStarted).Milliseconds(),
		"readiness_dependencies", len(readinessDependencies),
	)

	select {
	case <-serveErr:
		// Serve only returns on its own when something went wrong.
		logger.Error("server stopped unexpectedly",
			"event", "server_stopped",
			"outcome", "failure",
			"reason", "serve_error",
		)
		return exitRuntime
	case <-ctx.Done():
	}

	shutdownStarted := time.Now()
	logger.Info("shutdown signal received", "timeout", cfg.ShutdownTimeout.String())
	health.SetReady(false)

	return shutdownRun(logger, srv, serveErr, cfg.ShutdownTimeout, cleanupDurable, shutdownStarted)
}

type shutdownServer interface {
	Shutdown(context.Context) error
	Close() error
}

func shutdownRun(
	logger *slog.Logger,
	srv shutdownServer,
	serveErr <-chan error,
	timeout time.Duration,
	cleanup func() bool,
	started time.Time,
) int {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		cleanupOK := cleanup()
		logger.Error("graceful shutdown failed, closing connections",
			"event", "shutdown_summary",
			"outcome", "failure",
			"reason", shutdownReason(err, shutdownCtx),
			"cleanup_outcome", cleanupOutcome(cleanupOK),
			"duration_ms", time.Since(started).Milliseconds(),
		)
		return exitRuntime
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		cleanupOK := cleanup()
		logger.Error("server error during shutdown",
			"event", "shutdown_summary",
			"outcome", "failure",
			"reason", "serve_error",
			"cleanup_outcome", cleanupOutcome(cleanupOK),
			"duration_ms", time.Since(started).Milliseconds(),
		)
		return exitRuntime
	}
	cleanupOK := cleanup()
	if cleanupOK {
		logger.Info("shutdown complete",
			"event", "shutdown_summary",
			"outcome", "success",
			"reason", "signal",
			"cleanup_outcome", "success",
			"duration_ms", time.Since(started).Milliseconds(),
		)
	} else {
		logger.Error("shutdown cleanup failed",
			"event", "shutdown_summary",
			"outcome", "failure",
			"reason", "cleanup_error",
			"cleanup_outcome", "failure",
			"duration_ms", time.Since(started).Milliseconds(),
		)
	}
	return exitOK
}

func cleanupOutcome(ok bool) string {
	if ok {
		return "success"
	}
	return "failure"
}

func cleanupAll(approvalAudit, ownershipCleanup func() bool) bool {
	approvalOK := approvalAudit()
	ownershipOK := ownershipCleanup()
	return approvalOK && ownershipOK
}

func onceCleanup(cleanup func() bool) func() bool {
	done := false
	result := false
	return func() bool {
		if done {
			return result
		}
		done = true
		result = cleanup()
		return result
	}
}

func shutdownReason(err error, ctx context.Context) string {
	if errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return "timeout"
	}
	return "shutdown_error"
}

func closePool(logger *slog.Logger, name string, closeFn func() error) bool {
	if closeFn == nil {
		return true
	}
	if err := closeFn(); err != nil {
		logger.Error("cannot close " + name + " database pool")
		return false
	}
	logger.Debug(name + " database pool closed")
	return true
}
