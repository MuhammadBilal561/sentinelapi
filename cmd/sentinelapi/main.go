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
	if closeOwnership != nil {
		defer func() {
			if err := closeOwnership(); err != nil {
				logger.Error("cannot close resource ownership database pool")
			}
		}()
	}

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
		defer func() {
			if closeErr := store.Close(); closeErr != nil {
				logger.Error("cannot close approval/audit database pool")
			}
		}()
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

	select {
	case err := <-serveErr:
		// Serve only returns on its own when something went wrong.
		logger.Error("server stopped unexpectedly", "error", err.Error())
		return exitRuntime
	case <-ctx.Done():
	}

	logger.Info("shutdown signal received", "timeout", cfg.ShutdownTimeout.String())
	health.SetReady(false)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed, closing connections", "error", err.Error())
		_ = srv.Close()
		return exitRuntime
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server error during shutdown", "error", err.Error())
		return exitRuntime
	}
	logger.Info("shutdown complete")
	return exitOK
}
