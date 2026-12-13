package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// ActionFingerprint is a typed SHA-256 fingerprint that binds an authenticated
// agent, a trusted tool's metadata and the exact arguments that were canonical
// encoded. It is always formatted as "sha256:" followed by 64 lowercase hex
// digits.
type ActionFingerprint string

// String implements fmt.Stringer.
func (f ActionFingerprint) String() string { return string(f) }

// Valid returns true when the fingerprint has the expected shape.
func (f ActionFingerprint) Valid() bool { return audit.ValidActionFingerprint(string(f)) }

// fingerprintDomain separates approval action fingerprints from every other
// SHA-256 use in the service.
const fingerprintDomain = "sentinelapi.approval.action.v1\x00"

// ComputeFingerprint produces the SHA-256 fingerprint of action a. The result
// includes the agent ID, the tool name, version, risk and trusted executor ID,
// and the canonical encoding of arguments, bound together with a domain prefix
// so that no other data can produce the same string.
func ComputeFingerprint(a Action) (ActionFingerprint, error) {
	if a.Principal.IsZero() || !authn.ValidAgentID(a.Principal.AgentID()) {
		return "", ErrInvalidPrincipal
	}
	if !registry.ValidToolName(a.Tool.Name) {
		return "", ErrInvalidTool
	}
	if a.Tool.Version <= 0 {
		return "", ErrInvalidTool
	}
	switch a.Tool.Risk {
	case registry.RiskRead, registry.RiskWrite:
	default:
		return "", ErrInvalidTool
	}
	if !registry.ValidExecutorID(a.Tool.Executor) {
		return "", ErrInvalidTool
	}
	if a.Arguments == nil {
		return "", ErrInvalidArguments
	}
	payload := map[string]any{
		"agent_id":      a.Principal.AgentID(),
		"tool_name":     a.Tool.Name,
		"tool_version":  json.Number(strconv.Itoa(a.Tool.Version)),
		"tool_risk":     string(a.Tool.Risk),
		"tool_executor": a.Tool.Executor,
		"arguments":     a.Arguments,
	}
	b, err := canonical.Encode(payload)
	if err != nil {
		return "", ErrInvalidArguments
	}
	h := sha256.New()
	_, _ = h.Write([]byte(fingerprintDomain))
	_, _ = h.Write(b)
	return ActionFingerprint("sha256:" + hex.EncodeToString(h.Sum(nil))), nil
}
