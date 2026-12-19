package config

import (
	"strings"
	"testing"
)

func TestResourceOwnershipPathIsRequired(t *testing.T) {
	base := map[string]string{
		EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic,
	}
	for name, env := range map[string]map[string]string{
		"unset":           base,
		"empty":           {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: ""},
		"only whitespace": {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(env))
			if err == nil {
				t.Fatal("Load accepted a configuration without RESOURCE_OWNERSHIP_PATH")
			}
			if !strings.Contains(err.Error(), EnvResourceOwnershipPath) || !strings.Contains(err.Error(), "required") {
				t.Errorf("the error should say the variable is required: %v", err)
			}
			if cfg != (Config{}) {
				t.Errorf("a failed Load must return the zero Config, got %+v", cfg)
			}
		})
	}
}

func TestResourceOwnershipPathHasNoDefault(t *testing.T) {
	if Defaults().ResourceOwnershipPath != "" {
		t.Fatalf("Defaults().ResourceOwnershipPath = %q; there must be no implicit ownership file", Defaults().ResourceOwnershipPath)
	}
}

func TestResourceOwnershipPathValue(t *testing.T) {
	for _, p := range []string{
		"ownership.json", "/etc/sentinelapi/ownership.json", `C:\sentinel\ownership.json`, "path with spaces/ownership.json",
		strings.Repeat("a", 4096),
	} {
		cfg, err := Load(lookupExactly(map[string]string{
			EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath,
			EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: p,
		}))
		if err != nil || cfg.ResourceOwnershipPath != p {
			t.Errorf("path %.30q: %q, %v", p, cfg.ResourceOwnershipPath, err)
		}
	}
	cfg, err := Load(lookupExactly(map[string]string{
		EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath,
		EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: "  ownership.json  ",
	}))
	if err != nil || cfg.ResourceOwnershipPath != "ownership.json" {
		t.Errorf("surrounding space should be trimmed: %q, %v", cfg.ResourceOwnershipPath, err)
	}
	for name, p := range map[string]string{"NUL byte": "ownership\x00.json", "too long": strings.Repeat("a", 4097)} {
		_, err := Load(lookupExactly(map[string]string{
			EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath,
			EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: p,
		}))
		if err == nil || !strings.Contains(err.Error(), EnvResourceOwnershipPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResourceOwnershipEnvironmentNameIsStable(t *testing.T) {
	if EnvResourceOwnershipPath != "RESOURCE_OWNERSHIP_PATH" {
		t.Fatalf("EnvResourceOwnershipPath = %q", EnvResourceOwnershipPath)
	}
}
