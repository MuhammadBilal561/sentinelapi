package ownership

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validOwnershipJSON = `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo"}]}`

func TestParseValidOwnershipConfiguration(t *testing.T) {
	provider, err := Parse([]byte(validOwnershipJSON))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"})
	if err != nil || owner != "t_demo" {
		t.Fatalf("Owner = %q, %v", owner, err)
	}
}

func TestLoadOwnershipConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.json")
	if err := os.WriteFile(path, []byte(validOwnershipJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := Load(path)
	if err != nil || provider.Len() != 1 {
		t.Fatalf("Load = %v, %v", provider, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file was accepted")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("directory was accepted")
	}
}

func TestParseRejectsInvalidOwnershipConfiguration(t *testing.T) {
	cases := map[string]string{
		"empty":             "",
		"root array":        `[]`,
		"bad version":       `{"ownership_version":2,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo"}]}`,
		"missing version":   `{"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo"}]}`,
		"missing resources": `{"ownership_version":1}`,
		"empty resources":   `{"ownership_version":1,"resources":[]}`,
		"unknown field":     `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo","owner":"t_x"}]}`,
		"duplicate key":     `{"ownership_version":1,"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo"}]}`,
		"duplicate mapping": `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_demo"},{"resource_type":"order","resource_id":"ord_1","tenant_id":"t_other"}]}`,
		"bad type":          `{"ownership_version":1,"resources":[{"resource_type":"Bad Type","resource_id":"ord_1","tenant_id":"t_demo"}]}`,
		"bad id":            `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"bad id","tenant_id":"t_demo"}]}`,
		"bad tenant":        `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"demo"}]}`,
		"not object":        `{"ownership_version":1,"resources":["order"]}`,
		"missing tenant":    `{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1"}]}`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(text)); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}

func TestParseRejectsOversizedOwnershipConfiguration(t *testing.T) {
	padded := validOwnershipJSON + strings.Repeat(" ", MaxFileBytes)
	if _, err := Parse([]byte(padded)); err == nil {
		t.Fatal("oversized configuration was accepted")
	}
}

func TestNewStaticProviderErrorIsWrapped(t *testing.T) {
	_, err := Parse([]byte(`{"ownership_version":1,"resources":[{"resource_type":"order","resource_id":"ord_1","tenant_id":"demo"}]}`))
	if err == nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v, want ErrInvalidConfig", err)
	}
}

func TestParseRejectsTooManyResourceEntries(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"ownership_version":1,"resources":[`)
	for i := 0; i <= MaxResources; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"resource_type":"order","resource_id":"ord_%d","tenant_id":"t_demo"}`, i)
	}
	b.WriteString(`]}`)
	if _, err := Parse([]byte(b.String())); err == nil {
		t.Fatal("configuration with too many resources was accepted")
	}
}
