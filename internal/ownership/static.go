package ownership

import (
	"context"
	"fmt"
)

// Entry is one exact resource-to-owner mapping in the reference provider.
type Entry struct {
	ResourceType string
	ResourceID   string
	TenantID     string
}

// StaticProvider is an immutable, configuration-backed ownership provider. It
// is a reference implementation, not a live ownership database.
type StaticProvider struct {
	owners map[ResourceRef]string
}

// NewStaticProvider validates and copies entries. An empty list is refused.
func NewStaticProvider(entries []Entry) (*StaticProvider, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no resource mappings", ErrInvalidConfig)
	}
	owners := make(map[ResourceRef]string, len(entries))
	for _, entry := range entries {
		if !ValidResourceType(entry.ResourceType) {
			return nil, fmt.Errorf("%w: invalid resource type", ErrInvalidConfig)
		}
		if !ValidResourceID(entry.ResourceID) {
			return nil, fmt.Errorf("%w: invalid resource ID", ErrInvalidConfig)
		}
		if !ValidTenantID(entry.TenantID) {
			return nil, fmt.Errorf("%w: invalid tenant ID", ErrInvalidConfig)
		}
		ref := ResourceRef{Type: entry.ResourceType, ID: entry.ResourceID}
		if _, dup := owners[ref]; dup {
			return nil, fmt.Errorf("%w: duplicate resource mapping", ErrInvalidConfig)
		}
		owners[ref] = entry.TenantID
	}
	return &StaticProvider{owners: owners}, nil
}

// Len returns the number of configured resource mappings.
func (p *StaticProvider) Len() int {
	if p == nil {
		return 0
	}
	return len(p.owners)
}

// Owner implements Provider. An unknown or malformed resource returns
// ErrNotFound; a nil provider, nil context or cancelled context returns
// ErrUnavailable.
func (p *StaticProvider) Owner(ctx context.Context, resource ResourceRef) (string, error) {
	if p == nil || p.owners == nil {
		return "", ErrUnavailable
	}
	if ctx == nil {
		return "", fmt.Errorf("%w: nil context", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if !ValidResourceType(resource.Type) || !ValidResourceID(resource.ID) {
		return "", ErrNotFound
	}
	owner, ok := p.owners[resource]
	if !ok {
		return "", ErrNotFound
	}
	return owner, nil
}
