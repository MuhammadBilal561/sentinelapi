package reviewers

// Principal is a server-established reviewer identity. The only way to obtain
// a non-zero Principal is a successful Authenticator.Authenticate call: the
// field is unexported and there is no other constructor.
type Principal struct {
	reviewerID string
}

// ReviewerID returns the authenticated reviewer's identifier.
func (p Principal) ReviewerID() string { return p.reviewerID }

// IsZero reports whether p carries no authenticated reviewer identity.
func (p Principal) IsZero() bool { return p.reviewerID == "" }

const (
	MinReviewerIDLen = 3
	MaxReviewerIDLen = 64
)

// ValidReviewerID reports whether s is a reviewer identifier: 3-64 characters,
// starting with a lowercase ASCII letter and continuing with lowercase letters,
// digits, underscores or hyphens.
func ValidReviewerID(s string) bool {
	if len(s) < MinReviewerIDLen || len(s) > MaxReviewerIDLen {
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
