package approval

import (
	"errors"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
)

func validBinding() AuthorizationBinding {
	return AuthorizationBinding{
		ToolName:          "payments.refund",
		AuthorizedTenant:  "t_acme",
		PolicyTenantField: "tenant_id",
		PolicyOutcome:     policy.OutcomeRequireApproval,
		Resource: ResourceBinding{
			Mode: ResourceOwned, Type: "order", IDField: "order_id", TenantField: "tenant_id",
		},
	}
}

func mustBindingFingerprint(t *testing.T, b AuthorizationBinding) BindingFingerprint {
	t.Helper()
	got, err := ComputeBindingFingerprint(b)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestBindingFingerprintIsDeterministic(t *testing.T) {
	b := validBinding()
	first := mustBindingFingerprint(t, b)
	second := mustBindingFingerprint(t, b)
	if first != second || !first.Valid() {
		t.Fatalf("fingerprints = %s, %s", first, second)
	}
}

func TestBindingFingerprintSeparatesSecurityFields(t *testing.T) {
	base := mustBindingFingerprint(t, validBinding())
	cases := map[string]AuthorizationBinding{
		"authorized tenant": func() AuthorizationBinding { b := validBinding(); b.AuthorizedTenant = "t_other"; return b }(),
		"policy field":      func() AuthorizationBinding { b := validBinding(); b.PolicyTenantField = "account_tenant"; return b }(),
		"resource mode": func() AuthorizationBinding {
			b := validBinding()
			b.Resource = ResourceBinding{Mode: ResourceNone}
			return b
		}(),
		"resource type":     func() AuthorizationBinding { b := validBinding(); b.Resource.Type = "account"; return b }(),
		"resource id field": func() AuthorizationBinding { b := validBinding(); b.Resource.IDField = "account_id"; return b }(),
		"resource tenant":   func() AuthorizationBinding { b := validBinding(); b.Resource.TenantField = "owner_tenant"; return b }(),
	}
	seen := map[BindingFingerprint]string{base: "base"}
	for name, binding := range cases {
		fingerprint := mustBindingFingerprint(t, binding)
		if fingerprint == base {
			t.Errorf("%s did not change the fingerprint", name)
		}
		if previous, ok := seen[fingerprint]; ok {
			t.Errorf("%s collided with %s", name, previous)
		}
		seen[fingerprint] = name
	}
}

func TestBindingFingerprintRejectsInvalidInput(t *testing.T) {
	cases := map[string]AuthorizationBinding{
		"empty tool":                func() AuthorizationBinding { b := validBinding(); b.ToolName = ""; return b }(),
		"bad tenant":                func() AuthorizationBinding { b := validBinding(); b.AuthorizedTenant = "acme"; return b }(),
		"bad policy field":          func() AuthorizationBinding { b := validBinding(); b.PolicyTenantField = "Bad Field"; return b }(),
		"unknown outcome":           func() AuthorizationBinding { b := validBinding(); b.PolicyOutcome = "MAYBE"; return b }(),
		"unknown mode":              func() AuthorizationBinding { b := validBinding(); b.Resource.Mode = "sometimes"; return b }(),
		"none with fields":          func() AuthorizationBinding { b := validBinding(); b.Resource.Mode = ResourceNone; return b }(),
		"empty policy tenant field": func() AuthorizationBinding { b := validBinding(); b.PolicyTenantField = ""; return b }(),
		"allow outcome":             func() AuthorizationBinding { b := validBinding(); b.PolicyOutcome = policy.OutcomeAllow; return b }(),
		"deny outcome":              func() AuthorizationBinding { b := validBinding(); b.PolicyOutcome = policy.OutcomeDeny; return b }(),
		"empty resource type":       func() AuthorizationBinding { b := validBinding(); b.Resource.Type = ""; return b }(),
		"empty resource id field":   func() AuthorizationBinding { b := validBinding(); b.Resource.IDField = ""; return b }(),
		"bad resource type": func() AuthorizationBinding {
			b := validBinding()
			b.Resource.Type = "Bad Type"
			return b
		}(),
		"bad id field": func() AuthorizationBinding {
			b := validBinding()
			b.Resource.IDField = "Bad Field"
			return b
		}(),
		"bad resource tenant": func() AuthorizationBinding {
			b := validBinding()
			b.Resource.TenantField = "Bad Field"
			return b
		}(),
	}
	for name, binding := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ComputeBindingFingerprint(binding); !errors.Is(err, ErrInvalidBinding) {
				t.Fatalf("error = %v, want ErrInvalidBinding", err)
			}
		})
	}
}

func TestBindingOwnedTenantFieldIsOptional(t *testing.T) {
	b := validBinding()
	b.Resource.TenantField = ""
	if _, err := ComputeBindingFingerprint(b); err != nil {
		t.Fatalf("owned binding without tenant field: %v", err)
	}
}

func TestBindingFingerprintGolden(t *testing.T) {
	const want BindingFingerprint = "sha256:9b23e2409161d87972f2ab0a137c5cf5ecaeb921e28aa386130751c177f9a184"
	got := mustBindingFingerprint(t, validBinding())
	if got != want {
		t.Fatalf("binding fingerprint = %s, want %s", got, want)
	}
}
