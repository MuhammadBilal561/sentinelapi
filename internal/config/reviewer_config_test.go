package config

import (
	"strings"
	"testing"
)

func TestReviewerConfigPathIsRequired(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"unset":           {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath},
		"empty":           {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: ""},
		"only whitespace": {EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(env))
			if err == nil {
				t.Fatal("Load accepted a configuration without REVIEWER_CONFIG_PATH")
			}
			if !strings.Contains(err.Error(), EnvReviewerConfigPath) || !strings.Contains(err.Error(), "required") {
				t.Errorf("the error should say the variable is required: %v", err)
			}
			if cfg != (Config{}) {
				t.Errorf("a failed Load must return the zero Config, got %+v", cfg)
			}
		})
	}
}

func TestReviewerConfigPathHasNoDefault(t *testing.T) {
	if Defaults().ReviewerConfigPath != "" {
		t.Fatalf("Defaults().ReviewerConfigPath = %q; there must be no implicit reviewer file", Defaults().ReviewerConfigPath)
	}
}

func TestReviewerConfigPathValue(t *testing.T) {
	for _, p := range []string{
		"reviewers.json", "/etc/sentinelapi/reviewers.json", `C:\sentinel\reviewers.json`, "path with spaces/reviewers.json",
		strings.Repeat("a", 4096),
	} {
		cfg, err := Load(lookupExactly(map[string]string{
			EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: p, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath,
		}))
		if err != nil || cfg.ReviewerConfigPath != p {
			t.Errorf("path %.30q: %q, %v", p, cfg.ReviewerConfigPath, err)
		}
	}
	cfg, err := Load(lookupExactly(map[string]string{
		EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: "  reviewers.json  ", EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath,
	}))
	if err != nil || cfg.ReviewerConfigPath != "reviewers.json" {
		t.Errorf("surrounding space should be trimmed: %q, %v", cfg.ReviewerConfigPath, err)
	}
	for name, p := range map[string]string{"NUL byte": "reviewers\x00.json", "too long": strings.Repeat("a", 4097)} {
		_, err := Load(lookupExactly(map[string]string{
			EnvAgentConfigPath: testAgentConfigPath, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: p, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath,
		}))
		if err == nil || !strings.Contains(err.Error(), EnvReviewerConfigPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReviewerEnvironmentNameIsStable(t *testing.T) {
	if EnvReviewerConfigPath != "REVIEWER_CONFIG_PATH" {
		t.Fatalf("EnvReviewerConfigPath = %q", EnvReviewerConfigPath)
	}
}
