// Package config loads and validates SentinelAPI runtime configuration from
// environment variables.
//
// Configuration is read once at startup. Invalid configuration is reported
// together (all problems at once) so the process can refuse to start.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Environment variable names.
const (
	EnvHTTPAddr                     = "HTTP_ADDR"
	EnvLogLevel                     = "LOG_LEVEL"
	EnvReadHeaderTimeout            = "HTTP_READ_HEADER_TIMEOUT"
	EnvReadTimeout                  = "HTTP_READ_TIMEOUT"
	EnvWriteTimeout                 = "HTTP_WRITE_TIMEOUT"
	EnvIdleTimeout                  = "HTTP_IDLE_TIMEOUT"
	EnvShutdownTimeout              = "SHUTDOWN_TIMEOUT"
	EnvToolRegistryPath             = "TOOL_REGISTRY_PATH"
	EnvAgentConfigPath              = "AGENT_CONFIG_PATH"
	EnvPolicyConfigPath             = "POLICY_CONFIG_PATH"
	EnvReviewerConfigPath           = "REVIEWER_CONFIG_PATH"
	EnvResourceOwnershipBackend     = "RESOURCE_OWNERSHIP_BACKEND"
	EnvResourceOwnershipPath        = "RESOURCE_OWNERSHIP_PATH"
	EnvResourceOwnershipDatabaseURL = "RESOURCE_OWNERSHIP_DATABASE_URL"
	EnvApprovalAuditBackend         = "APPROVAL_AUDIT_BACKEND"
	EnvApprovalAuditDatabaseURL     = "APPROVAL_AUDIT_DATABASE_URL"
	EnvApprovalAuditSchemaTimeout   = "APPROVAL_AUDIT_SCHEMA_TIMEOUT"
	EnvApprovalAuditVerifyTimeout   = "APPROVAL_AUDIT_VERIFY_TIMEOUT"
	EnvApprovalAuditQueryTimeout    = "APPROVAL_AUDIT_QUERY_TIMEOUT"
)

const (
	OwnershipBackendStatic   = "static"
	OwnershipBackendPostgres = "postgres"

	ApprovalAuditBackendMemory   = "memory"
	ApprovalAuditBackendPostgres = "postgres"
)

// DefaultToolRegistryPath is where the tool registry is read from when
// TOOL_REGISTRY_PATH is not set. A relative path is resolved against the
// process's working directory, so run the service from the repository root or
// set an absolute path.
const DefaultToolRegistryPath = "examples/config/tools.json"

// maxPathLen bounds every configured file path. It is far above any real path
// and only exists to refuse absurd values early.
const maxPathLen = 4096

// Config is the validated runtime configuration.
type Config struct {
	HTTPAddr          string
	LogLevel          slog.Level
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration

	// ToolRegistryPath is the tool registry JSON file loaded at startup.
	ToolRegistryPath string

	// AgentConfigPath is the agent configuration file (agents, credential
	// hashes and tool permissions) loaded at startup. It has no default and
	// must be set: the service will not start with an implicit set of agents.
	AgentConfigPath string

	// PolicyConfigPath is the tenant policy configuration file loaded at
	// startup. It has no default and must be set.
	PolicyConfigPath string

	// ReviewerConfigPath is the reviewer credential and scope configuration
	// file loaded at startup. It has no default and must be set.
	ReviewerConfigPath string

	// ResourceOwnershipBackend selects static or postgres ownership. It has no
	// default.
	ResourceOwnershipBackend string

	// ResourceOwnershipPath is the static resource-to-tenant mapping. It is
	// required only for the static backend.
	ResourceOwnershipPath string

	// ResourceOwnershipDatabaseURL is the PostgreSQL connection URL. It is
	// required only for the postgres backend and is never logged.
	ResourceOwnershipDatabaseURL string

	// ApprovalAuditBackend selects in-memory or durable approval/audit storage.
	ApprovalAuditBackend string

	// ApprovalAuditDatabaseURL is the durable PostgreSQL connection URL. It is
	// required only for the postgres backend and is never logged.
	ApprovalAuditDatabaseURL string

	// ApprovalAuditSchemaTimeout bounds startup schema validation.
	ApprovalAuditSchemaTimeout time.Duration
	// ApprovalAuditVerifyTimeout bounds full startup audit-chain verification.
	ApprovalAuditVerifyTimeout time.Duration
	// ApprovalAuditQueryTimeout bounds ordinary runtime persistence queries.
	ApprovalAuditQueryTimeout time.Duration
}

// LookupFunc looks up an environment variable, like os.LookupEnv.
type LookupFunc func(key string) (string, bool)

// Defaults returns the documented default configuration.
func Defaults() Config {
	return Config{
		HTTPAddr:                   "127.0.0.1:8080",
		LogLevel:                   slog.LevelInfo,
		ReadHeaderTimeout:          5 * time.Second,
		ReadTimeout:                10 * time.Second,
		WriteTimeout:               15 * time.Second,
		IdleTimeout:                60 * time.Second,
		ShutdownTimeout:            10 * time.Second,
		ApprovalAuditSchemaTimeout: 5 * time.Second,
		ApprovalAuditVerifyTimeout: 30 * time.Second,
		ApprovalAuditQueryTimeout:  5 * time.Second,
		ToolRegistryPath:           DefaultToolRegistryPath,
	}
}

// Load builds a Config from the environment. A variable that is unset, empty
// or only whitespace keeps its default. Every invalid value is reported; the
// returned error joins all of them. Load never reads or reports variables it
// does not own.
func Load(lookup LookupFunc) (Config, error) {
	cfg := Defaults()
	var errs []error

	if v, ok := value(lookup, EnvHTTPAddr); ok {
		if err := validateAddr(v); err != nil {
			errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvHTTPAddr, v, err))
		} else {
			cfg.HTTPAddr = v
		}
	}

	if v, ok := value(lookup, EnvLogLevel); ok {
		level, err := parseLogLevel(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvLogLevel, v, err))
		} else {
			cfg.LogLevel = level
		}
	}

	if v, ok := value(lookup, EnvToolRegistryPath); ok {
		if err := validatePath(v); err != nil {
			errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvToolRegistryPath, truncate(v, 200), err))
		} else {
			cfg.ToolRegistryPath = v
		}
	}

	// The agent configuration has no default: starting without one would mean
	// either serving without authentication or guessing which file to trust.
	if v, ok := value(lookup, EnvAgentConfigPath); !ok {
		errs = append(errs, fmt.Errorf("%s is required: set it to the path of the agent configuration file (see README)", EnvAgentConfigPath))
	} else if err := validatePath(v); err != nil {
		errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvAgentConfigPath, truncate(v, 200), err))
	} else {
		cfg.AgentConfigPath = v
	}

	if v, ok := value(lookup, EnvPolicyConfigPath); !ok {
		errs = append(errs, fmt.Errorf("%s is required: set it to the path of the policy configuration file (see README)", EnvPolicyConfigPath))
	} else if err := validatePath(v); err != nil {
		errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvPolicyConfigPath, truncate(v, 200), err))
	} else {
		cfg.PolicyConfigPath = v
	}

	if v, ok := value(lookup, EnvReviewerConfigPath); !ok {
		errs = append(errs, fmt.Errorf("%s is required: set it to the path of the reviewer configuration file (see README)", EnvReviewerConfigPath))
	} else if err := validatePath(v); err != nil {
		errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvReviewerConfigPath, truncate(v, 200), err))
	} else {
		cfg.ReviewerConfigPath = v
	}

	backend, backendSet := value(lookup, EnvResourceOwnershipBackend)
	if !backendSet {
		errs = append(errs, fmt.Errorf("%s is required: set it to %q or %q", EnvResourceOwnershipBackend, OwnershipBackendStatic, OwnershipBackendPostgres))
	} else {
		switch backend {
		case OwnershipBackendStatic, OwnershipBackendPostgres:
			cfg.ResourceOwnershipBackend = backend
		default:
			errs = append(errs, fmt.Errorf("%s must be %q or %q", EnvResourceOwnershipBackend, OwnershipBackendStatic, OwnershipBackendPostgres))
		}
	}
	ownershipPath, ownershipPathSet := value(lookup, EnvResourceOwnershipPath)
	ownershipURL, ownershipURLSet := value(lookup, EnvResourceOwnershipDatabaseURL)
	switch backend {
	case OwnershipBackendStatic:
		if !ownershipPathSet {
			errs = append(errs, fmt.Errorf("%s is required for the static ownership backend", EnvResourceOwnershipPath))
		} else if err := validatePath(ownershipPath); err != nil {
			errs = append(errs, fmt.Errorf("invalid %s %q: %w", EnvResourceOwnershipPath, truncate(ownershipPath, 200), err))
		} else {
			cfg.ResourceOwnershipPath = ownershipPath
		}
		if ownershipURLSet {
			errs = append(errs, fmt.Errorf("%s must not be set when %s=%q", EnvResourceOwnershipDatabaseURL, EnvResourceOwnershipBackend, OwnershipBackendStatic))
		}
	case OwnershipBackendPostgres:
		if !ownershipURLSet {
			errs = append(errs, fmt.Errorf("%s is required for the postgres ownership backend", EnvResourceOwnershipDatabaseURL))
		} else if err := validateOpaqueValue(ownershipURL); err != nil {
			errs = append(errs, fmt.Errorf("invalid %s: %w", EnvResourceOwnershipDatabaseURL, err))
		} else {
			cfg.ResourceOwnershipDatabaseURL = ownershipURL
		}
		if ownershipPathSet {
			errs = append(errs, fmt.Errorf("%s must not be set when %s=%q", EnvResourceOwnershipPath, EnvResourceOwnershipBackend, OwnershipBackendPostgres))
		}
	}

	approvalAuditBackend, approvalAuditBackendSet := value(lookup, EnvApprovalAuditBackend)
	if !approvalAuditBackendSet {
		errs = append(errs, fmt.Errorf("%s is required: set it to %q or %q", EnvApprovalAuditBackend, ApprovalAuditBackendMemory, ApprovalAuditBackendPostgres))
	} else {
		switch approvalAuditBackend {
		case ApprovalAuditBackendMemory, ApprovalAuditBackendPostgres:
			cfg.ApprovalAuditBackend = approvalAuditBackend
		default:
			errs = append(errs, fmt.Errorf("%s must be %q or %q", EnvApprovalAuditBackend, ApprovalAuditBackendMemory, ApprovalAuditBackendPostgres))
		}
	}
	approvalAuditURL, approvalAuditURLSet := value(lookup, EnvApprovalAuditDatabaseURL)
	switch approvalAuditBackend {
	case ApprovalAuditBackendMemory:
		if approvalAuditURLSet {
			errs = append(errs, fmt.Errorf("%s must not be set when %s=%q", EnvApprovalAuditDatabaseURL, EnvApprovalAuditBackend, ApprovalAuditBackendMemory))
		}
	case ApprovalAuditBackendPostgres:
		if !approvalAuditURLSet {
			errs = append(errs, fmt.Errorf("%s is required for the postgres approval/audit backend", EnvApprovalAuditDatabaseURL))
		} else if err := validateOpaqueValue(approvalAuditURL); err != nil {
			errs = append(errs, fmt.Errorf("invalid %s: %w", EnvApprovalAuditDatabaseURL, err))
		} else {
			cfg.ApprovalAuditDatabaseURL = approvalAuditURL
		}
	}

	durations := []struct {
		name string
		dst  *time.Duration
	}{
		{EnvReadHeaderTimeout, &cfg.ReadHeaderTimeout},
		{EnvReadTimeout, &cfg.ReadTimeout},
		{EnvWriteTimeout, &cfg.WriteTimeout},
		{EnvIdleTimeout, &cfg.IdleTimeout},
		{EnvShutdownTimeout, &cfg.ShutdownTimeout},
		{EnvApprovalAuditSchemaTimeout, &cfg.ApprovalAuditSchemaTimeout},
		{EnvApprovalAuditVerifyTimeout, &cfg.ApprovalAuditVerifyTimeout},
		{EnvApprovalAuditQueryTimeout, &cfg.ApprovalAuditQueryTimeout},
	}
	for _, d := range durations {
		v, ok := value(lookup, d.name)
		if !ok {
			continue
		}
		parsed, err := parsePositiveDuration(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid %s %q: %w", d.name, v, err))
			continue
		}
		*d.dst = parsed
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// value returns the trimmed value of key and whether it is set and non-empty.
func value(lookup LookupFunc, key string) (string, bool) {
	v, ok := lookup(key)
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// validatePath checks that a file path is plausible. It does not touch the
// filesystem: whether the file exists and is a valid registry is decided when
// the registry is loaded.
func validatePath(v string) error {
	if len(v) > maxPathLen {
		return fmt.Errorf("must be at most %d bytes long", maxPathLen)
	}
	if strings.ContainsRune(v, 0) {
		return errors.New("must not contain a NUL character")
	}
	return nil
}

func validateOpaqueValue(v string) error {
	if len(v) > maxPathLen {
		return fmt.Errorf("must be at most %d bytes long", maxPathLen)
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] == 0x7f {
			return errors.New("must not contain whitespace or control characters")
		}
	}
	return nil
}

// truncate shortens s for display in an error message.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func parseLogLevel(v string) (slog.Level, error) {
	switch strings.ToLower(v) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, errors.New("must be one of: debug, info, warn, error")
}

func parsePositiveDuration(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, errors.New("not a valid duration (examples: 500ms, 5s, 2m)")
	}
	if d <= 0 {
		return 0, errors.New("must be greater than zero")
	}
	return d, nil
}

// validateAddr checks a host:port listen address. The host must be a literal
// loopback IP address (IPv4 in 127.0.0.0/8 or IPv6 ::1), because the service
// speaks plain HTTP and must not be reachable beyond the local host. Empty
// hosts, hostnames and non-loopback addresses are refused. Port 0 asks the
// operating system for a free port.
func validateAddr(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return errors.New("must be in host:port form, for example 127.0.0.1:8080")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return errors.New("port must be a number between 0 and 65535")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errors.New("host must be a literal IP address, for example 127.0.0.1 or [::1]")
	}
	if !ip.IsLoopback() {
		return errors.New("host must be a loopback address (127.0.0.0/8 or ::1)")
	}
	return nil
}
