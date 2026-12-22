package audit

import "fmt"

// EventType is one of the fixed events this ledger records.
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
	// EventPolicyAllowed records a policy decision that permits the call to
	// continue to later controls.
	EventPolicyAllowed EventType = "policy.allowed"
	// EventPolicyApprovalRequired records a policy decision that requires human
	// approval before execution.
	EventPolicyApprovalRequired EventType = "policy.approval_required"
	// EventPolicyDenied records a policy decision that stops processing.
	EventPolicyDenied EventType = "policy.denied"
	// EventExecutionStarted records that a governed tool execution is about to
	// start.
	EventExecutionStarted EventType = "execution.started"
	// EventExecutionSucceeded records a completed tool execution.
	EventExecutionSucceeded EventType = "execution.succeeded"
	// EventExecutionFailed records a tool execution that returned an error.
	EventExecutionFailed EventType = "execution.failed"
	// EventOwnershipAllowed records that resource ownership matched the
	// policy-authorized tenant.
	EventOwnershipAllowed EventType = "ownership.allowed"
	// EventOwnershipDenied records a missing resource, ownership mismatch or
	// invalid trusted resource reference.
	EventOwnershipDenied EventType = "ownership.denied"
	// EventOwnershipUnavailable records an ownership provider failure or an
	// indeterminate answer.
	EventOwnershipUnavailable EventType = "ownership.unavailable"
)

// String returns the stable event name.
func (t EventType) String() string { return string(t) }

func (t EventType) valid() bool {
	switch t {
	case EventApprovalRequested, EventApprovalApproved, EventApprovalRejected,
		EventApprovalExpired, EventApprovalConsumed,
		EventPolicyAllowed, EventPolicyApprovalRequired, EventPolicyDenied,
		EventExecutionStarted, EventExecutionSucceeded, EventExecutionFailed,
		EventOwnershipAllowed, EventOwnershipDenied, EventOwnershipUnavailable:
		return true
	}
	return false
}

func (t EventType) approvalEvent() bool {
	switch t {
	case EventApprovalRequested, EventApprovalApproved, EventApprovalRejected,
		EventApprovalExpired, EventApprovalConsumed:
		return true
	}
	return false
}

// ReasonCode is a fixed, non-sensitive reason recorded with policy, ownership
// and execution events. It mirrors their stable reason codes without importing
// those packages.
type ReasonCode string

const (
	// Policy reasons.
	ReasonAllowed            ReasonCode = "ALLOWED"
	ReasonApprovalRequired   ReasonCode = "APPROVAL_REQUIRED"
	ReasonEngineUnavailable  ReasonCode = "ENGINE_UNAVAILABLE"
	ReasonInvalidPrincipal   ReasonCode = "INVALID_PRINCIPAL"
	ReasonAgentNotConfigured ReasonCode = "AGENT_NOT_CONFIGURED"
	ReasonToolNotMapped      ReasonCode = "TOOL_NOT_MAPPED"
	ReasonInvalidArguments   ReasonCode = "INVALID_ARGUMENTS"
	ReasonTenantMissing      ReasonCode = "TENANT_MISSING"
	ReasonTenantNotString    ReasonCode = "TENANT_NOT_STRING"
	ReasonTenantNotAllowed   ReasonCode = "TENANT_NOT_ALLOWED"
	ReasonUnsupportedRisk    ReasonCode = "UNSUPPORTED_RISK"

	// Execution reasons.
	ReasonExecutionStarted   ReasonCode = "EXECUTION_STARTED"
	ReasonExecutionSucceeded ReasonCode = "EXECUTION_SUCCEEDED"
	ReasonExecutionFailed    ReasonCode = "EXECUTION_FAILED"

	// Ownership reasons.
	ReasonOwnershipAllowed     ReasonCode = "OWNERSHIP_ALLOWED"
	ReasonOwnershipDenied      ReasonCode = "OWNERSHIP_DENIED"
	ReasonOwnershipUnavailable ReasonCode = "OWNERSHIP_UNAVAILABLE"
)

// String returns the stable reason-code name.
func (r ReasonCode) String() string { return string(r) }

// validFor reports whether r is the reason an actual writer uses for event
// type t. It intentionally rejects known reason codes attached to the wrong
// event.
func (r ReasonCode) validFor(t EventType) bool {
	switch t {
	case EventPolicyAllowed:
		return r == ReasonAllowed
	case EventPolicyApprovalRequired:
		return r == ReasonApprovalRequired
	case EventPolicyDenied:
		switch r {
		case ReasonEngineUnavailable, ReasonInvalidPrincipal, ReasonAgentNotConfigured,
			ReasonToolNotMapped, ReasonInvalidArguments, ReasonTenantMissing,
			ReasonTenantNotString, ReasonTenantNotAllowed, ReasonUnsupportedRisk:
			return true
		}
	case EventExecutionStarted:
		return r == ReasonExecutionStarted
	case EventExecutionSucceeded:
		return r == ReasonExecutionSucceeded
	case EventExecutionFailed:
		return r == ReasonExecutionFailed
	case EventOwnershipAllowed:
		return r == ReasonOwnershipAllowed
	case EventOwnershipDenied:
		return r == ReasonOwnershipDenied
	case EventOwnershipUnavailable:
		return r == ReasonOwnershipUnavailable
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
	TenantID          string
	ActionFingerprint string
	ReviewerID        string
	ReasonCode        ReasonCode
}

// Validate checks that ev has the required metadata for its type. Approval
// events require an approval ID and no reason code. Policy, ownership and
// execution events require the fixed reason code compatible with their event
// type; an approval ID is optional because a policy or ownership decision can
// precede approval creation and a read execution has no approval. ReviewerID
// must be present only for approved and rejected events.
func (e Event) Validate() error {
	if !e.Type.valid() {
		return fmt.Errorf("%w: event type", ErrInvalidEvent)
	}
	if e.ApprovalID != "" && !ValidApprovalID(e.ApprovalID) {
		return fmt.Errorf("%w: approval ID", ErrInvalidEvent)
	}
	if !validAgentID(e.AgentID) {
		return fmt.Errorf("%w: agent ID", ErrInvalidEvent)
	}
	if !validToolName(e.ToolName) {
		return fmt.Errorf("%w: tool name", ErrInvalidEvent)
	}
	if e.TenantID != "" && !validTenantID(e.TenantID) {
		return fmt.Errorf("%w: tenant ID", ErrInvalidEvent)
	}
	if !ValidActionFingerprint(e.ActionFingerprint) {
		return fmt.Errorf("%w: action fingerprint", ErrInvalidEvent)
	}
	if e.Type.approvalEvent() {
		if !ValidApprovalID(e.ApprovalID) {
			return fmt.Errorf("%w: approval ID", ErrInvalidEvent)
		}
		if e.ReasonCode != "" {
			return fmt.Errorf("%w: unexpected reason code", ErrInvalidEvent)
		}
	} else if !e.ReasonCode.validFor(e.Type) {
		return fmt.Errorf("%w: reason code", ErrInvalidEvent)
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

func validTenantID(s string) bool {
	if len(s) < 3 || len(s) > 34 || s[0] != 't' || s[1] != '_' {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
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
