package audit

import "time"

// Record is one immutable entry in the audit chain.
type Record struct {
	// Sequence starts at 1 and increases by one for every record.
	Sequence uint64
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
