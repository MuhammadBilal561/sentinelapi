package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

// The required configuration paths have no defaults. lookupFrom supplies them
// unless a test sets them itself, so unrelated tests keep exercising only what
// they were written to exercise. Tests of each requirement use lookupExactly.
const (
	testAgentConfigPath     = "agents.json"
	testPolicyConfigPath    = "policy.json"
	testReviewerConfigPath  = "reviewers.json"
	testOwnershipConfigPath = "ownership.json"
)

func lookupFrom(env map[string]string) LookupFunc {
	withAgents := map[string]string{
		EnvAgentConfigPath:          testAgentConfigPath,
		EnvPolicyConfigPath:         testPolicyConfigPath,
		EnvReviewerConfigPath:       testReviewerConfigPath,
		EnvResourceOwnershipBackend: OwnershipBackendStatic,
		EnvResourceOwnershipPath:    testOwnershipConfigPath,
		EnvApprovalAuditBackend:     ApprovalAuditBackendMemory,
	}
	for k, v := range env {
		withAgents[k] = v
	}
	return lookupExactly(withAgents)
}

// lookupExactly serves exactly the given variables and nothing else.
func lookupExactly(env map[string]string) LookupFunc {
	return func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	got, err := Load(lookupFrom(nil))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := Config{
		HTTPAddr:                   "127.0.0.1:8080",
		LogLevel:                   slog.LevelInfo,
		ReadHeaderTimeout:          5 * time.Second,
		ReadTimeout:                10 * time.Second,
		WriteTimeout:               15 * time.Second,
		IdleTimeout:                60 * time.Second,
		ShutdownTimeout:            10 * time.Second,
		ToolRegistryPath:           "examples/config/tools.json",
		AgentConfigPath:            testAgentConfigPath,
		PolicyConfigPath:           testPolicyConfigPath,
		ReviewerConfigPath:         testReviewerConfigPath,
		ResourceOwnershipBackend:   OwnershipBackendStatic,
		ResourceOwnershipPath:      testOwnershipConfigPath,
		ApprovalAuditBackend:       ApprovalAuditBackendMemory,
		ApprovalAuditSchemaTimeout: 5 * time.Second,
		ApprovalAuditVerifyTimeout: 30 * time.Second,
		ApprovalAuditQueryTimeout:  5 * time.Second,
	}
	if got != want {
		t.Fatalf("Load() = %+v, want %+v", got, want)
	}
}

func TestLoadEmptyValuesKeepDefaults(t *testing.T) {
	got, err := Load(lookupFrom(map[string]string{
		EnvHTTPAddr: "", EnvLogLevel: "   ", EnvReadTimeout: "",
	}))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := Defaults()
	want.AgentConfigPath = testAgentConfigPath   // required, so never part of Defaults
	want.PolicyConfigPath = testPolicyConfigPath // required, so never part of Defaults
	want.ReviewerConfigPath = testReviewerConfigPath
	want.ResourceOwnershipBackend = OwnershipBackendStatic
	want.ResourceOwnershipPath = testOwnershipConfigPath
	want.ApprovalAuditBackend = ApprovalAuditBackendMemory
	if got != want {
		t.Fatalf("Load() = %+v, want defaults %+v", got, want)
	}
}

func TestLoadOverrides(t *testing.T) {
	got, err := Load(lookupFrom(map[string]string{
		EnvHTTPAddr:                   "127.0.0.1:9090",
		EnvLogLevel:                   "DEBUG",
		EnvReadHeaderTimeout:          "1s",
		EnvReadTimeout:                "2s",
		EnvWriteTimeout:               "3s",
		EnvIdleTimeout:                "4m",
		EnvShutdownTimeout:            "500ms",
		EnvToolRegistryPath:           "/etc/sentinelapi/tools.json",
		EnvAgentConfigPath:            "/etc/sentinelapi/agents.json",
		EnvPolicyConfigPath:           "/etc/sentinelapi/policy.json",
		EnvReviewerConfigPath:         "/etc/sentinelapi/reviewers.json",
		EnvResourceOwnershipPath:      "/etc/sentinelapi/ownership.json",
		EnvApprovalAuditSchemaTimeout: "7s",
		EnvApprovalAuditVerifyTimeout: "45s",
		EnvApprovalAuditQueryTimeout:  "3s",
	}))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := Config{
		HTTPAddr:                   "127.0.0.1:9090",
		LogLevel:                   slog.LevelDebug,
		ReadHeaderTimeout:          time.Second,
		ReadTimeout:                2 * time.Second,
		WriteTimeout:               3 * time.Second,
		IdleTimeout:                4 * time.Minute,
		ShutdownTimeout:            500 * time.Millisecond,
		ToolRegistryPath:           "/etc/sentinelapi/tools.json",
		AgentConfigPath:            "/etc/sentinelapi/agents.json",
		PolicyConfigPath:           "/etc/sentinelapi/policy.json",
		ReviewerConfigPath:         "/etc/sentinelapi/reviewers.json",
		ResourceOwnershipBackend:   OwnershipBackendStatic,
		ResourceOwnershipPath:      "/etc/sentinelapi/ownership.json",
		ApprovalAuditBackend:       ApprovalAuditBackendMemory,
		ApprovalAuditSchemaTimeout: 7 * time.Second,
		ApprovalAuditVerifyTimeout: 45 * time.Second,
		ApprovalAuditQueryTimeout:  3 * time.Second,
	}
	if got != want {
		t.Fatalf("Load() = %+v, want %+v", got, want)
	}
}

func TestLoadAcceptsValidAddresses(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:8080", "127.0.0.2:8080", "[::1]:8080",
		"127.0.0.1:0", "127.0.0.1:65535",
	} {
		t.Run(addr, func(t *testing.T) {
			if _, err := Load(lookupFrom(map[string]string{EnvHTTPAddr: addr})); err != nil {
				t.Fatalf("Load() error = %v, want nil", err)
			}
		})
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantVar string
	}{
		{"address without port", map[string]string{EnvHTTPAddr: "127.0.0.1"}, EnvHTTPAddr},
		{"address with text port", map[string]string{EnvHTTPAddr: "127.0.0.1:http"}, EnvHTTPAddr},
		{"address port too large", map[string]string{EnvHTTPAddr: "127.0.0.1:70000"}, EnvHTTPAddr},
		{"address negative port", map[string]string{EnvHTTPAddr: "127.0.0.1:-1"}, EnvHTTPAddr},
		{"address bad host", map[string]string{EnvHTTPAddr: "bad host:8080"}, EnvHTTPAddr},
		{"address with url", map[string]string{EnvHTTPAddr: "http://127.0.0.1:8080"}, EnvHTTPAddr},
		{"address empty host", map[string]string{EnvHTTPAddr: ":8080"}, EnvHTTPAddr},
		{"address any IPv4", map[string]string{EnvHTTPAddr: "0.0.0.0:8080"}, EnvHTTPAddr},
		{"address any IPv6", map[string]string{EnvHTTPAddr: "[::]:8080"}, EnvHTTPAddr},
		{"address localhost", map[string]string{EnvHTTPAddr: "localhost:8080"}, EnvHTTPAddr},
		{"address private IPv4", map[string]string{EnvHTTPAddr: "192.168.1.10:8080"}, EnvHTTPAddr},
		{"address hostname", map[string]string{EnvHTTPAddr: "my-host.example.com:8080"}, EnvHTTPAddr},
		{"unknown log level", map[string]string{EnvLogLevel: "verbose"}, EnvLogLevel},
		{"numeric log level", map[string]string{EnvLogLevel: "INFO+2"}, EnvLogLevel},
		{"malformed read header timeout", map[string]string{EnvReadHeaderTimeout: "soon"}, EnvReadHeaderTimeout},
		{"zero read timeout", map[string]string{EnvReadTimeout: "0s"}, EnvReadTimeout},
		{"negative write timeout", map[string]string{EnvWriteTimeout: "-5s"}, EnvWriteTimeout},
		{"duration without unit", map[string]string{EnvIdleTimeout: "30"}, EnvIdleTimeout},
		{"zero shutdown timeout", map[string]string{EnvShutdownTimeout: "0"}, EnvShutdownTimeout},
		{"zero schema timeout", map[string]string{EnvApprovalAuditSchemaTimeout: "0s"}, EnvApprovalAuditSchemaTimeout},
		{"negative verify timeout", map[string]string{EnvApprovalAuditVerifyTimeout: "-1s"}, EnvApprovalAuditVerifyTimeout},
		{"malformed query timeout", map[string]string{EnvApprovalAuditQueryTimeout: "later"}, EnvApprovalAuditQueryTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(lookupFrom(tt.env))
			if err == nil {
				t.Fatal("Load() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantVar) {
				t.Fatalf("error %q does not name %s", err, tt.wantVar)
			}
		})
	}
}

func TestLoadReportsAllProblemsAtOnce(t *testing.T) {
	_, err := Load(lookupFrom(map[string]string{
		EnvHTTPAddr:    "nonsense",
		EnvLogLevel:    "loud",
		EnvReadTimeout: "-1s",
	}))
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}
	for _, name := range []string{EnvHTTPAddr, EnvLogLevel, EnvReadTimeout} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not mention %s", err, name)
		}
	}
}

func TestLoadReturnsZeroConfigOnError(t *testing.T) {
	cfg, err := Load(lookupFrom(map[string]string{EnvLogLevel: "loud"}))
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}
	if cfg != (Config{}) {
		t.Fatalf("Load() config = %+v, want zero value on error", cfg)
	}
}

func TestLoadIgnoresUnrelatedVariables(t *testing.T) {
	const secret = "super-secret-token-value"
	_, err := Load(lookupFrom(map[string]string{
		"API_KEY":   secret,
		EnvLogLevel: "loud",
	}))
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked an unrelated variable: %q", err)
	}
}
