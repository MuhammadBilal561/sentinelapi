package config

import (
	"strings"
	"testing"
)

func approvalAuditBaseEnv() map[string]string {
	return map[string]string{
		EnvAgentConfigPath:          testAgentConfigPath,
		EnvPolicyConfigPath:         testPolicyConfigPath,
		EnvReviewerConfigPath:       testReviewerConfigPath,
		EnvResourceOwnershipBackend: OwnershipBackendStatic,
		EnvResourceOwnershipPath:    testOwnershipConfigPath,
	}
}

func withApprovalAuditEnv(extra map[string]string) map[string]string {
	out := approvalAuditBaseEnv()
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestApprovalAuditBackendSelection(t *testing.T) {
	const databaseURL = "postgres://user:password@127.0.0.1:5432/sentinelapi?sslmode=disable"
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(Config) bool
	}{
		{
			name:    "missing backend",
			env:     map[string]string{},
			wantErr: EnvApprovalAuditBackend,
		},
		{
			name:    "unknown backend",
			env:     map[string]string{EnvApprovalAuditBackend: "sqlite"},
			wantErr: EnvApprovalAuditBackend,
		},
		{
			name:    "memory rejects database URL",
			env:     map[string]string{EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvApprovalAuditDatabaseURL: databaseURL},
			wantErr: EnvApprovalAuditDatabaseURL,
		},
		{
			name:    "postgres requires database URL",
			env:     map[string]string{EnvApprovalAuditBackend: ApprovalAuditBackendPostgres},
			wantErr: EnvApprovalAuditDatabaseURL,
		},
		{
			name: "memory selected",
			env:  map[string]string{EnvApprovalAuditBackend: ApprovalAuditBackendMemory},
			check: func(c Config) bool {
				return c.ApprovalAuditBackend == ApprovalAuditBackendMemory && c.ApprovalAuditDatabaseURL == ""
			},
		},
		{
			name: "postgres selected",
			env:  map[string]string{EnvApprovalAuditBackend: ApprovalAuditBackendPostgres, EnvApprovalAuditDatabaseURL: databaseURL},
			check: func(c Config) bool {
				return c.ApprovalAuditBackend == ApprovalAuditBackendPostgres && c.ApprovalAuditDatabaseURL == databaseURL
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(withApprovalAuditEnv(tc.env)))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want reference to %s", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(cfg) {
				t.Fatalf("config = %+v", cfg)
			}
		})
	}
}

func TestApprovalAuditEnvironmentNamesAreStable(t *testing.T) {
	if EnvApprovalAuditBackend != "APPROVAL_AUDIT_BACKEND" ||
		EnvApprovalAuditDatabaseURL != "APPROVAL_AUDIT_DATABASE_URL" {
		t.Fatalf("unexpected environment names: %q %q", EnvApprovalAuditBackend, EnvApprovalAuditDatabaseURL)
	}
}
