package main

import (
	"os"
	"path/filepath"
	"testing"
)

const testOwnershipJSON = `{
  "ownership_version": 1,
  "resources": [
    {"resource_type":"order","resource_id":"ord_1","tenant_id":"t_acme"},
    {"resource_type":"order","resource_id":"ord_1001","tenant_id":"t_acme"},
    {"resource_type":"order","resource_id":"ord_1042","tenant_id":"t_acme"},
    {"resource_type":"account","resource_id":"acct_1","tenant_id":"t_acme"}
  ]
}`

func writeOwnership(t testing.TB, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ownership.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func validOwnershipPath(t testing.TB) string {
	t.Helper()
	return writeOwnership(t, testOwnershipJSON)
}

func exampleOwnershipPath() string {
	return filepath.Join(repoRoot(), "examples", "config", "ownership.example.json")
}
