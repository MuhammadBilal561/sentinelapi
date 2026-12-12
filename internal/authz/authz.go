// Package authz decides whether an authenticated agent may use a tool.
//
// This is tool-level permission only: an exact, per-agent allow-list of tool
// names. It does not look at arguments, so it cannot express "only tenant X" or
// "only order Y"; those need tenant- or resource-level checks that do not exist
// yet. Everything not explicitly granted is denied.
//
// The package knows nothing about credentials. It receives a Principal that
// internal/authn produced, and a tool name.
package authz

import (
	"errors"
	"fmt"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

// ErrDenied is the only error Authorize returns. It does not say whether the
// agent, the tool or the grant was the problem.
var ErrDenied = errors.New("authz: permission denied")

// Authorizer holds each agent's allowed tools. It is immutable after New and
// safe for concurrent use. A nil *Authorizer denies everything.
type Authorizer struct {
	grants map[string]map[string]struct{} // agent ID -> set of tool names
}

// New builds an Authorizer from agent ID -> allowed tool names. The slices are
// copied. It rejects an invalid agent ID, an empty tool name, and a tool listed
// twice for one agent. An agent with no tools is allowed and can use nothing.
// Whether the tools exist is not this package's business; the loader that
// builds the grants checks them against the registry.
func New(grants map[string][]string) (*Authorizer, error) {
	out := make(map[string]map[string]struct{}, len(grants))
	for agent, tools := range grants {
		if !authn.ValidAgentID(agent) {
			return nil, errors.New("authz: invalid agent ID")
		}
		set := make(map[string]struct{}, len(tools))
		for _, tool := range tools {
			if tool == "" {
				return nil, fmt.Errorf("authz: agent %s has an empty tool name", agent)
			}
			if _, dup := set[tool]; dup {
				return nil, fmt.Errorf("authz: agent %s lists a tool twice", agent)
			}
			set[tool] = struct{}{}
		}
		out[agent] = set
	}
	return &Authorizer{grants: out}, nil
}

// Authorize returns nil only if p is an authenticated agent that has been
// granted exactly this tool name. The comparison is exact and case-sensitive:
// there are no wildcards, prefixes or roles.
func (a *Authorizer) Authorize(p authn.Principal, tool string) error {
	if a == nil || p.IsZero() || tool == "" {
		return ErrDenied
	}
	set, ok := a.grants[p.AgentID()]
	if !ok {
		return ErrDenied
	}
	if _, ok := set[tool]; !ok {
		return ErrDenied
	}
	return nil
}

// Agents returns the number of agents that have a grant list.
func (a *Authorizer) Agents() int {
	if a == nil {
		return 0
	}
	return len(a.grants)
}
