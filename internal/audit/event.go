package audit

import "fmt"

// EventType is one of the fixed approval lifecycle events this ledger records.
type EventType string

const (
	// EventApprovalRequested records that a policy-required approval was
	// created.
	EventApprovalRequested EventType = "approval.requested"
	// EventApprovalApproved records an approval decision.
	EventApprovalApproved EventType = "approval.approved"
	// EventApprovalRejected records a rejection decision.
	EventApprovalRejected EventType = "approval.rejected"
	// EventApprovalExpired records a pending approval reaching its deadline.
	EventApprovalExpired EventType = "approval.expired"
	// EventApprovalConsumed records the single successful use of an approval.
	EventApprovalConsumed EventType = "approval.consumed"
)

// String returns the stable event name.
func (t EventType) String() string { return string(t) }

func (t EventType) valid() bool {
	switch t {
	case EventApprovalRequested, EventApprovalApproved, EventApprovalRejected,
		EventApprovalExpired, EventApprovalConsumed:
		return true
	}
	return false
}

// Event is the fixed, typed metadata of one audit record. Events contain no
// free-form text, request content, credentials, secrets, argument values or
// headers.
type Event struct {
	Type              EventType
	ApprovalID        string
	AgentID           string
	ToolName          string
	ActionFingerprint string
	ReviewerID        string
}

// Validate checks that ev has the required metadata for its type. ReviewerID
// must be present only for approved and rejected events.
func (e Event) Validate() error {
	if !e.Type.valid() {
		return fmt.Errorf("%w: event type", ErrInvalidEvent)
	}
	if !ValidApprovalID(e.ApprovalID) {
		return fmt.Errorf("%w: approval ID", ErrInvalidEvent)
	}
	if !validAgentID(e.AgentID) {
		return fmt.Errorf("%w: agent ID", ErrInvalidEvent)
	}
	if !validToolName(e.ToolName) {
		return fmt.Errorf("%w: tool name", ErrInvalidEvent)
	}
	if !ValidActionFingerprint(e.ActionFingerprint) {
		return fmt.Errorf("%w: action fingerprint", ErrInvalidEvent)
	}
	switch e.Type {
	case EventApprovalApproved, EventApprovalRejected:
		if !validReviewerID(e.ReviewerID) {
			return fmt.Errorf("%w: reviewer ID", ErrInvalidEvent)
		}
	default:
		if e.ReviewerID != "" {
			return fmt.Errorf("%w: unexpected reviewer ID", ErrInvalidEvent)
		}
	}
	return nil
}

// ValidApprovalID reports whether s has the approval ID shape used by this
// service: "apr_" followed by 16 lowercase hexadecimal digits.
func ValidApprovalID(s string) bool {
	if len(s) != 4+16 || s[:4] != "apr_" {
		return false
	}
	for i := 4; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidActionFingerprint reports whether s is "sha256:" followed by 64
// lowercase hexadecimal digits.
func ValidActionFingerprint(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || s[:len(prefix)] != prefix {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validHash(s string) bool {
	return ValidActionFingerprint(s)
}

func validAgentID(s string) bool {
	if len(s) < 3 || len(s) > 64 {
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

func validToolName(s string) bool {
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

func validReviewerID(s string) bool {
	if len(s) < 3 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}
