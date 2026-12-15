// Package ownership verifies that a protected resource belongs to the tenant
// authorized by policy.
//
// The package defines a small provider boundary and a strict,
// configuration-backed reference implementation. It does not evaluate policy,
// authenticate callers or execute tools. Resource type and ID come from
// trusted registry metadata and validated arguments; the authoritative owning
// tenant comes only from the provider.
package ownership

import (
	"context"
	"errors"

	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

var (
	// ErrNotFound means the resource is unknown. Callers must not distinguish
	// it from an ownership mismatch in an HTTP response.
	ErrNotFound = errors.New("ownership: resource not found")

	// ErrUnavailable means ownership could not be determined.
	ErrUnavailable = errors.New("ownership: provider unavailable")

	// ErrInvalidConfig means the ownership configuration is missing,
	// malformed or outside its limits.
	ErrInvalidConfig = errors.New("ownership: invalid configuration")
)

// MaxResourceIDLen bounds a resource identifier.
const MaxResourceIDLen = 128

// ResourceRef is the minimum typed reference needed for an ownership lookup.
type ResourceRef struct {
	Type string
	ID   string
}

// Provider determines the authoritative owning tenant of one resource.
//
// Implementations must be immutable or concurrency-safe, must honour ctx, and
// must return ErrNotFound for an unknown resource and ErrUnavailable when the
// answer cannot be determined. An empty tenant with a nil error is invalid.
type Provider interface {
	Owner(ctx context.Context, resource ResourceRef) (tenantID string, err error)
}

// ValidResourceType reports whether s is a valid resource type. Resource types
// use the same lowercase dot-separated grammar as tool names.
func ValidResourceType(s string) bool { return registry.ValidToolName(s) }

// ValidResourceID reports whether s is a bounded, non-empty ASCII resource ID.
func ValidResourceID(s string) bool {
	if len(s) == 0 || len(s) > MaxResourceIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '_', c == '-', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

// ValidTenantID is the tenant grammar used by policy and ownership data.
func ValidTenantID(s string) bool { return policy.ValidTenantID(s) }
