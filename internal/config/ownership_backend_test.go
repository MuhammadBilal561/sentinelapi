package config

import (
	"strings"
	"testing"
)

func ownershipBaseEnv() map[string]string {
	return map[string]string{
		EnvAgentConfigPath:      testAgentConfigPath,
		EnvPolicyConfigPath:     testPolicyConfigPath,
		EnvReviewerConfigPath:   testReviewerConfigPath,
		EnvApprovalAuditBackend: ApprovalAuditBackendMemory,
	}
}

func withEnv(base map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestResourceOwnershipBackendIsRequired(t *testing.T) {
	_, err := Load(lookupExactly(withEnv(ownershipBaseEnv(), map[string]string{
		EnvResourceOwnershipPath: testOwnershipConfigPath,
	})))
	if err == nil || !strings.Contains(err.Error(), EnvResourceOwnershipBackend) || !strings.Contains(err.Error(), "required") {
		t.Fatalf("error = %v", err)
	}
}

func TestResourceOwnershipBackendSelection(t *testing.T) {
	const databaseURL = "postgres://user:password@127.0.0.1:5432/sentinelapi?sslmode=disable"
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(Config) bool
	}{
		{
			name:    "unknown backend",
			env:     map[string]string{EnvResourceOwnershipBackend: "sqlite"},
			wantErr: EnvResourceOwnershipBackend,
		},
		{
			name:    "static requires path",
			env:     map[string]string{EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic},
			wantErr: EnvResourceOwnershipPath,
		},
		{
			name: "static rejects database URL",
			env: map[string]string{
				EnvResourceOwnershipBackend:     OwnershipBackendStatic,
				EnvResourceOwnershipPath:        testOwnershipConfigPath,
				EnvResourceOwnershipDatabaseURL: databaseURL,
			},
			wantErr: EnvResourceOwnershipDatabaseURL,
		},
		{
			name:    "postgres requires database URL",
			env:     map[string]string{EnvResourceOwnershipBackend: OwnershipBackendPostgres},
			wantErr: EnvResourceOwnershipDatabaseURL,
		},
		{
			name: "postgres rejects static path",
			env: map[string]string{
				EnvResourceOwnershipBackend:     OwnershipBackendPostgres,
				EnvResourceOwnershipDatabaseURL: databaseURL,
				EnvResourceOwnershipPath:        testOwnershipConfigPath,
			},
			wantErr: EnvResourceOwnershipPath,
		},
		{
			name: "static selected",
			env: map[string]string{
				EnvApprovalAuditBackend: ApprovalAuditBackendMemory, EnvResourceOwnershipBackend: OwnershipBackendStatic,
				EnvResourceOwnershipPath: testOwnershipConfigPath,
			},
			check: func(c Config) bool {
				return c.ResourceOwnershipBackend == OwnershipBackendStatic && c.ResourceOwnershipPath == testOwnershipConfigPath &&
					c.ResourceOwnershipDatabaseURL == ""
			},
		},
		{
			name: "postgres selected",
			env: map[string]string{
				EnvResourceOwnershipBackend:     OwnershipBackendPostgres,
				EnvResourceOwnershipDatabaseURL: databaseURL,
			},
			check: func(c Config) bool {
				return c.ResourceOwnershipBackend == OwnershipBackendPostgres &&
					c.ResourceOwnershipDatabaseURL == databaseURL && c.ResourceOwnershipPath == ""
			},
		},
		{
			name: "postgres rejects whitespace in URL",
			env: map[string]string{
				EnvResourceOwnershipBackend:     OwnershipBackendPostgres,
				EnvResourceOwnershipDatabaseURL: "postgres://user:password@127.0.0.1/db?sslmode=disable extra",
			},
			wantErr: EnvResourceOwnershipDatabaseURL,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(lookupExactly(withEnv(ownershipBaseEnv(), tc.env)))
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

func TestResourceOwnershipEnvironmentNamesAreStable(t *testing.T) {
	if EnvResourceOwnershipBackend != "RESOURCE_OWNERSHIP_BACKEND" ||
		EnvResourceOwnershipDatabaseURL != "RESOURCE_OWNERSHIP_DATABASE_URL" {
		t.Fatalf("unexpected environment names: %q %q", EnvResourceOwnershipBackend, EnvResourceOwnershipDatabaseURL)
	}
}
