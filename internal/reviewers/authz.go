package reviewers

import (
	"errors"
	"fmt"
	"sort"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

// ErrDenied is the only error Authorize returns. It does not disclose whether
// the reviewer, agent or tool was the reason.
var ErrDenied = errors.New("reviewers: permission denied")

// Scope is the explicit set of agents and tools one reviewer may access.
type Scope struct {
	Agents []string
	Tools  []string
}

type scopeSet struct {
	agents map[string]struct{}
	tools  map[string]struct{}
}

// Authorizer holds each reviewer's scoped permissions. It is immutable after
// New and safe for concurrent use. A nil *Authorizer denies everything.
type Authorizer struct {
	grants map[string]scopeSet
}

// NewAuthorizer builds an Authorizer from reviewer ID -> scope. It rejects
// invalid IDs, empty scopes, and duplicate entries.
func NewAuthorizer(grants map[string]Scope) (*Authorizer, error) {
	out := make(map[string]scopeSet, len(grants))
	for reviewerID, scope := range grants {
		if !ValidReviewerID(reviewerID) {
			return nil, errors.New("reviewers: invalid reviewer ID")
		}
		if len(scope.Agents) == 0 || len(scope.Tools) == 0 {
			return nil, fmt.Errorf("reviewers: reviewer %s has an empty scope", reviewerID)
		}
		agents := make(map[string]struct{}, len(scope.Agents))
		for _, agent := range scope.Agents {
			if !authn.ValidAgentID(agent) {
				return nil, errors.New("reviewers: invalid agent ID in scope")
			}
			if _, dup := agents[agent]; dup {
				return nil, errors.New("reviewers: duplicate agent in scope")
			}
			agents[agent] = struct{}{}
		}
		tools := make(map[string]struct{}, len(scope.Tools))
		for _, tool := range scope.Tools {
			if !validScopedToolName(tool) {
				return nil, errors.New("reviewers: invalid tool name in scope")
			}
			if _, dup := tools[tool]; dup {
				return nil, errors.New("reviewers: duplicate tool in scope")
			}
			tools[tool] = struct{}{}
		}
		out[reviewerID] = scopeSet{agents: agents, tools: tools}
	}
	return &Authorizer{grants: out}, nil
}

// Authorize returns nil only when p is authenticated and the approval's agent
// and tool are both within that reviewer's explicit scope.
func (a *Authorizer) Authorize(p Principal, agentID, toolName string) error {
	if a == nil || p.IsZero() || agentID == "" || toolName == "" {
		return ErrDenied
	}
	scope, ok := a.grants[p.ReviewerID()]
	if !ok {
		return ErrDenied
	}
	if _, ok := scope.agents[agentID]; !ok {
		return ErrDenied
	}
	if _, ok := scope.tools[toolName]; !ok {
		return ErrDenied
	}
	return nil
}

// ScopeFor returns defensive copies of the agent and tool grants for an
// authenticated reviewer. It never derives scope from request parameters.
// ok is false for a zero principal, a nil authorizer or a reviewer without a
// grant. An existing grant may be empty; callers must treat an empty scope as
// deny-all, matching Authorize.
func (a *Authorizer) ScopeFor(p Principal) (Scope, bool) {
	if a == nil || p.IsZero() {
		return Scope{}, false
	}
	set, ok := a.grants[p.ReviewerID()]
	if !ok {
		return Scope{}, false
	}
	agents := make([]string, 0, len(set.agents))
	for agent := range set.agents {
		agents = append(agents, agent)
	}
	tools := make([]string, 0, len(set.tools))
	for tool := range set.tools {
		tools = append(tools, tool)
	}
	sort.Strings(agents)
	sort.Strings(tools)
	return Scope{Agents: agents, Tools: tools}, true
}

// Reviewers returns the number of reviewers with a scope.
func (a *Authorizer) Reviewers() int {
	if a == nil {
		return 0
	}
	return len(a.grants)
}

func validScopedToolName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	segmentStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if segmentStart {
				return false
			}
			segmentStart = true
		case segmentStart:
			if c < 'a' || c > 'z' {
				return false
			}
			segmentStart = false
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return !segmentStart
}
