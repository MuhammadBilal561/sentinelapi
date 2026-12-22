package audit

import "time"

// FormatVersion identifies the canonical audit record format.
type FormatVersion uint16

const (
	FormatV2 FormatVersion = 2
	FormatV3 FormatVersion = 3
)

func (v FormatVersion) valid() bool { return v == FormatV2 || v == FormatV3 }

// Record is one immutable entry in the audit chain.
type Record struct {
	// Sequence starts at 1 and increases by one for every record.
	Sequence uint64
	// FormatVersion is 2 or 3. In-memory legacy callers may leave it zero,
	// which is normalized to v2 before hashing or verification.
	FormatVersion FormatVersion
	// At is the trusted UTC time at which the ledger accepted the event.
	At time.Time
	// Event is the fixed metadata that was recorded.
	Event Event
	// PreviousHash is GenesisHash for the first record and the preceding
	// record's hash otherwise.
	PreviousHash string
	// Hash is this record's domain-separated SHA-256 hash.
	Hash string
}

func (r Record) normalized() Record {
	if r.FormatVersion == 0 {
		r.FormatVersion = FormatV2
	}
	return r
}

// ValidateMetadata checks the record format version and tenant attribution
// without normalizing a zero version.
func (r Record) ValidateMetadata() error {
	if !r.FormatVersion.valid() {
		return ErrInvalidEvent
	}
	if r.FormatVersion == FormatV2 && r.Event.TenantID != "" {
		return ErrInvalidEvent
	}
	if r.Event.TenantID != "" && !validTenantID(r.Event.TenantID) {
		return ErrInvalidEvent
	}
	return nil
}

func validateEventForVersion(ev Event, version FormatVersion) error {
	if !version.valid() {
		return ErrInvalidEvent
	}
	if version == FormatV2 && ev.TenantID != "" {
		return ErrInvalidEvent
	}
	return ev.Validate()
}
