package approval

import (
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// Action is a stripped-down view of an incoming request that drives the
// fingerprint and the approval's lifetime. It contains the trusted principal,
// tool metadata and the JSON arguments.
type Action struct {
	Principal authn.Principal
	Tool      registry.ToolInfo
	Arguments map[string]any
}
