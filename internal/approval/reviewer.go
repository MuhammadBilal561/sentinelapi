package approval

// Reviewer is a distinct typed identity, validated at construction and used by
// Approve and Reject. Changing after construction is not allowed; use NewReviewer
// to obtain a non-zero value from a string.
type Reviewer struct {
	id string
}

// NewReviewer validates and constructs a Reviewer. It is safe for concurrent
// use. The resulting value may be stored in records and later compared exactly.
func NewReviewer(id string) (Reviewer, error) {
	if id == "" || len(id) < 3 || len(id) > 64 {
		return Reviewer{}, ErrInvalidReviewer
	}
	if !validReviewerID(id) {
		return Reviewer{}, ErrInvalidReviewer
	}
	return Reviewer{id: id}, nil
}

// String returns the reviewer identifier in its canonical form.
func (r Reviewer) String() string { return r.id }

// IsZero reports whether r has an empty identifier.
func (r Reviewer) IsZero() bool { return r.id == "" }

// ID returns the reviewer identifier.
func (r Reviewer) ID() string { return r.id }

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
