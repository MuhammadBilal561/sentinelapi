package config

import (
	"strings"
	"testing"
)

func TestAgentConfigPathIsRequired(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"unset":           {},
		"empty":           {EnvAgentConfigPath: ""},
		"only whitespace": {EnvAgentConfigPath: "   "},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(env))
			if err == nil {
				t.Fatal("Load accepted a configuration without AGENT_CONFIG_PATH")
			}
			if !strings.Contains(err.Error(), EnvAgentConfigPath) || !strings.Contains(err.Error(), "required") {
				t.Errorf("the error should say the variable is required: %v", err)
			}
			if cfg != (Config{}) {
				t.Errorf("a failed Load must return the zero Config, got %+v", cfg)
			}
		})
	}
}

// Other settings must not let the service start without agents.
func TestAgentConfigPathHasNoDefault(t *testing.T) {
	if Defaults().AgentConfigPath != "" {
		t.Fatalf("Defaults().AgentConfigPath = %q; there must be no implicit agent file", Defaults().AgentConfigPath)
	}
	if _, err := Load(lookupExactly(map[string]string{EnvHTTPAddr: "127.0.0.1:0", EnvToolRegistryPath: "tools.json"})); err == nil {
		t.Fatal("a fully specified configuration without agents was accepted")
	}
}

func TestAgentConfigPathValue(t *testing.T) {
	for _, p := range []string{
		"agents.json", "/etc/sentinelapi/agents.json", `C:\sentinel\agents.json`, "path with spaces/agents.json",
		strings.Repeat("a", 4096),
	} {
		cfg, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: p, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
		if err != nil || cfg.AgentConfigPath != p {
			t.Errorf("path %.30q: %q, %v", p, cfg.AgentConfigPath, err)
		}
	}
	cfg, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: "  agents.json  ", EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
	if err != nil || cfg.AgentConfigPath != "agents.json" {
		t.Errorf("surrounding space should be trimmed: %q, %v", cfg.AgentConfigPath, err)
	}
	for name, p := range map[string]string{"NUL byte": "agents\x00.json", "too long": strings.Repeat("a", 4097)} {
		_, err := Load(lookupExactly(map[string]string{EnvAgentConfigPath: p, EnvPolicyConfigPath: testPolicyConfigPath, EnvReviewerConfigPath: testReviewerConfigPath, EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic, EnvResourceOwnershipPath: testOwnershipConfigPath}))
		if err == nil || !strings.Contains(err.Error(), EnvAgentConfigPath) {
			t.Errorf("%s: %v", name, err)
		} else if len(err.Error()) > 600 {
			t.Errorf("%s: the error echoes the whole value (%d bytes)", name, len(err.Error()))
		}
	}
}

func TestAgentConfigErrorIsReportedTogetherWithOthers(t *testing.T) {
	_, err := Load(lookupExactly(map[string]string{EnvLogLevel: "loud"}))
	if err == nil || !strings.Contains(err.Error(), EnvLogLevel) || !strings.Contains(err.Error(), EnvAgentConfigPath) {
		t.Fatalf("both problems should be reported at once: %v", err)
	}
}

func TestEnvironmentNamesAreStable(t *testing.T) {
	if EnvAgentConfigPath != "AGENT_CONFIG_PATH" {
		t.Fatalf("EnvAgentConfigPath = %q", EnvAgentConfigPath)
	}
}
