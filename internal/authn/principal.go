package authn

// Principal is a server-established agent identity. The only way to obtain a
// non-zero Principal is a successful Authenticator.Authenticate call, because
// the field is unexported and there is no other constructor. Code outside this
// package therefore cannot create an identity from a string, such as an
// agent_id taken from a request body.
type Principal struct {
	agentID string
}

// AgentID returns the authenticated agent's identifier. It is empty for the
// zero Principal.
func (p Principal) AgentID() string { return p.agentID }

// IsZero reports whether p is the zero Principal, which is not authenticated.
func (p Principal) IsZero() bool { return p.agentID == "" }

// Agent identifier rule: 3 to 64 characters, starting with a lowercase ASCII
// letter and continuing with lowercase letters, digits or underscores.
// Examples: support_bot, agent7. ASCII only, so no Unicode lookalike can pass.
const (
	MinAgentIDLen = 3
	MaxAgentIDLen = 64
)

// ValidAgentID reports whether s is a valid agent identifier.
func ValidAgentID(s string) bool {
	if len(s) < MinAgentIDLen || len(s) > MaxAgentIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_'):
		default:
			return false
		}
	}
	return true
}
