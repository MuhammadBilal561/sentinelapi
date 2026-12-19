package config

import (
	"strings"
	"testing"
)

func TestPolicyConfigPathIsRequired(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"unset":           {EnvAgentConfigPath: testAgentConfigPath},
		"empty":           {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: ""},
		"only whitespace": {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(env))
			if err == nil {
				t.Fatal("Load accepted a configuration without POLICY_CONFIG_PATH")
			}
			if !strings.Contains(err.Error(), EnvPolicyConfigPath) || !strings.Contains(err.Error(), "required") {
				t.Errorf("the error should say the variable is required: %v", err)
			}
			if cfg != (Config{}) {
				t.Errorf("a failed Load must return the zero Config, got %+v", cfg)
			}
		})
	}
}

func TestPolicyConfigPathHasNoDefault(t *testing.T) {
	if Defaults().PolicyConfigPath != "" {
		t.Fatalf("Defaults().PolicyConfigPath = %q; there must be no implicit policy file", Defaults().PolicyConfigPath)
	}
	if _, err := Load(lookupExactly(map[string]string{
		EnvAgentConfigPath:  testAgentConfigPath,
		EnvHTTPAddr:         "127.0.0.1:0",
		EnvToolRegistryPath: "tools.json",
	})); err == nil {
		t.Fatal("a fully specified configuration without policy was accepted")
	}
}

func TestPolicyConfigPathValue(t *testing.T) {
	for _, p := range []string{
		"policy.json", "/etc/sentinelapi/policy.json", `C:\sentinel\policy.json`, "path with spaces/policy.json",
		strings.Repeat("a", 4096),
	} {
		cfg, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: p, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
		if err != nil || cfg.PolicyConfigPath != p {
			t.Errorf("path %.30q: %q, %v", p, cfg.PolicyConfigPath, err)
		}
	}
	cfg, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: "  policy.json  ", EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
	if err != nil || cfg.PolicyConfigPath != "policy.json" {
		t.Errorf("surrounding space should be trimmed: %q, %v", cfg.PolicyConfigPath, err)
	}
	for name, p := range map[string]string{"NUL byte": "policy\x00.json", "too long": strings.Repeat("a", 4097)} {
		_, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: p, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
		if err == nil || !strings.Contains(err.Error(), EnvPolicyConfigPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPolicyConfigErrorIsReportedTogetherWithOthers(t *testing.T) {
	_, err := Load(lookupExactly(map[string]string{EnvLogLevel: "loud"}))
	if err == nil || !strings.Contains(err.Error(), EnvLogLevel) ||
		!strings.Contains(err.Error(), EnvAgentConfigPath) || !strings.Contains(err.Error(), EnvPolicyConfigPath) {
		t.Fatalf("all problems should be reported at once: %v", err)
	}
}

func TestPolicyEnvironmentNameIsStable(t *testing.T) {
	if EnvPolicyConfigPath != "POLICY_CONFIG_PATH" {
		t.Fatalf("EnvPolicyConfigPath = %q", EnvPolicyConfigPath)
	}
}
