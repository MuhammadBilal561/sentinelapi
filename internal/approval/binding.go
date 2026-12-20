package approval

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// BindingFingerprint is the SHA-256 of one authorization-binding context.
type BindingFingerprint string

func (f BindingFingerprint) String() string { return string(f) }

// Valid reports whether f has the project's fingerprint shape.
func (f BindingFingerprint) Valid() bool { return audit.ValidActionFingerprint(string(f)) }

// ResourceMode is the ownership interpretation bound into an approval.
type ResourceMode string

const (
	ResourceOwned ResourceMode = "owned"
	ResourceNone  ResourceMode = "none"
)

// ResourceBinding is approval-owned metadata describing the protected resource.
type ResourceBinding struct {
	Mode        ResourceMode
	Type        string
	IDField     string
	TenantField string
}

// AuthorizationBinding records the trusted interpretation used to authorize an
// approval without storing raw arguments or full policy configuration.
type AuthorizationBinding struct {
	ToolName          string
	AuthorizedTenant  string
	PolicyTenantField string
	PolicyOutcome     policy.Outcome
	Resource          ResourceBinding
}

const bindingDomain = "sentinelapi.approval.binding.v1\x00"

// ComputeBindingFingerprint validates and fingerprints b deterministically.
func ComputeBindingFingerprint(b AuthorizationBinding) (BindingFingerprint, error) {
	if !registry.ValidToolName(b.ToolName) {
		return "", ErrInvalidBinding
	}
	if !policy.ValidTenantID(b.AuthorizedTenant) {
		return "", ErrInvalidBinding
	}
	if !policy.ValidArgumentField(b.PolicyTenantField) {
		return "", ErrInvalidBinding
	}
	if b.PolicyOutcome != policy.OutcomeRequireApproval {
		return "", ErrInvalidBinding
	}
	switch b.Resource.Mode {
	case ResourceOwned:
		if !registry.ValidToolName(b.Resource.Type) || !policy.ValidArgumentField(b.Resource.IDField) {
			return "", ErrInvalidBinding
		}
		if b.Resource.TenantField != "" && !policy.ValidArgumentField(b.Resource.TenantField) {
			return "", ErrInvalidBinding
		}
	case ResourceNone:
		if b.Resource.Type != "" || b.Resource.IDField != "" || b.Resource.TenantField != "" {
			return "", ErrInvalidBinding
		}
	default:
		return "", ErrInvalidBinding
	}

	payload := map[string]any{
		"tool_name":             b.ToolName,
		"authorized_tenant":     b.AuthorizedTenant,
		"policy_tenant_field":   b.PolicyTenantField,
		"policy_outcome":        string(b.PolicyOutcome),
		"resource_mode":         string(b.Resource.Mode),
		"resource_type":         b.Resource.Type,
		"resource_id_field":     b.Resource.IDField,
		"resource_tenant_field": b.Resource.TenantField,
	}
	encoded, err := canonical.Encode(payload)
	if err != nil {
		return "", ErrInvalidBinding
	}
	h := sha256.New()
	_, _ = h.Write([]byte(bindingDomain))
	_, _ = h.Write(encoded)
	return BindingFingerprint("sha256:" + hex.EncodeToString(h.Sum(nil))), nil
}
