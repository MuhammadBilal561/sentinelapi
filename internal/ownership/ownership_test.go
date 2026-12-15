package ownership

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func validEntries() []Entry {
	return []Entry{
		{ResourceType: "order", ResourceID: "ord_1001", TenantID: "t_demo"},
		{ResourceType: "account", ResourceID: "acct_1001", TenantID: "t_demo"},
	}
}

func TestStaticProviderLookup(t *testing.T) {
	provider, err := NewStaticProvider(validEntries())
	if err != nil {
		t.Fatal(err)
	}
	if provider.Len() != 2 {
		t.Fatalf("Len = %d", provider.Len())
	}
	owner, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1001"})
	if err != nil || owner != "t_demo" {
		t.Fatalf("Owner = %q, %v", owner, err)
	}
	if _, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing resource error = %v", err)
	}
	if _, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "bad id"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invalid resource error = %v", err)
	}
}

func TestStaticProviderReturnsAuthoritativeDifferentTenant(t *testing.T) {
	provider, err := NewStaticProvider([]Entry{{ResourceType: "order", ResourceID: "ord_1", TenantID: "t_other"}})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"})
	if err != nil || owner != "t_other" {
		t.Fatalf("Owner = %q, %v", owner, err)
	}
}

func TestStaticProviderIsImmutable(t *testing.T) {
	entries := validEntries()
	provider, err := NewStaticProvider(entries)
	if err != nil {
		t.Fatal(err)
	}
	entries[0].TenantID = "t_changed"
	owner, err := provider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1001"})
	if err != nil || owner != "t_demo" {
		t.Fatalf("Owner after input mutation = %q, %v", owner, err)
	}
}

func TestStaticProviderRejectsInvalidEntries(t *testing.T) {
	cases := map[string][]Entry{
		"empty":          nil,
		"bad type":       {{ResourceType: "Bad Type", ResourceID: "ord_1", TenantID: "t_demo"}},
		"bad id":         {{ResourceType: "order", ResourceID: "bad id", TenantID: "t_demo"}},
		"empty id":       {{ResourceType: "order", ResourceID: "", TenantID: "t_demo"}},
		"long id":        {{ResourceType: "order", ResourceID: strings.Repeat("a", MaxResourceIDLen+1), TenantID: "t_demo"}},
		"bad tenant":     {{ResourceType: "order", ResourceID: "ord_1", TenantID: "demo"}},
		"duplicate pair": {{ResourceType: "order", ResourceID: "ord_1", TenantID: "t_demo"}, {ResourceType: "order", ResourceID: "ord_1", TenantID: "t_other"}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewStaticProvider(entries); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestStaticProviderFailsClosed(t *testing.T) {
	var nilProvider *StaticProvider
	if _, err := nilProvider.Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil provider error = %v", err)
	}
	if _, err := (&StaticProvider{}).Owner(context.Background(), ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("zero provider error = %v", err)
	}
	provider, err := NewStaticProvider(validEntries())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Owner(nil, ResourceRef{Type: "order", ID: "ord_1"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil context error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provider.Owner(ctx, ResourceRef{Type: "order", ID: "ord_1001"}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error = %v", err)
	}
}
