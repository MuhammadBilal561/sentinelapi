package audit

import (
	"fmt"
	"time"
)

// Verifier validates an audit chain incrementally. It retains only the
// previous hash, the number of verified records and any terminal failure, so
// memory use is constant relative to chain length. The zero value verifies
// from the fixed genesis hash.
type Verifier struct {
	count      uint64
	previous   string
	lastFormat FormatVersion
	failed     error
}

// NewVerifier returns an empty verifier positioned at the genesis hash.
func NewVerifier() *Verifier {
	return &Verifier{previous: GenesisHash}
}

// Add verifies the next record and advances only after every check succeeds.
// After a failure, the verifier remains failed and later Add or Finish calls
// cannot report success.
func (v *Verifier) Add(rec Record) error {
	if v == nil {
		return ErrUnavailable
	}
	if v.failed != nil {
		return v.failed
	}
	if v.previous == "" {
		v.previous = GenesisHash
	}
	rec = rec.normalized()
	if v.count == ^uint64(0) {
		return v.fail(fmt.Errorf("%w: sequence", ErrTampered))
	}
	expected := v.count + 1
	if rec.Sequence != expected {
		return v.fail(fmt.Errorf("%w: sequence", ErrTampered))
	}
	if rec.At.IsZero() || rec.At.Location() != time.UTC {
		return v.fail(fmt.Errorf("%w: timestamp", ErrTampered))
	}
	if !rec.FormatVersion.valid() || (v.lastFormat != 0 && rec.FormatVersion < v.lastFormat) {
		return v.fail(fmt.Errorf("%w: format version", ErrTampered))
	}
	if err := rec.ValidateMetadata(); err != nil {
		return v.fail(fmt.Errorf("%w: record metadata", ErrTampered))
	}
	if err := validateEventForVersion(rec.Event, rec.FormatVersion); err != nil {
		return v.fail(fmt.Errorf("%w: event metadata", ErrTampered))
	}
	if rec.PreviousHash != v.previous {
		return v.fail(fmt.Errorf("%w: previous hash", ErrTampered))
	}
	if !validHash(rec.Hash) {
		return v.fail(fmt.Errorf("%w: hash format", ErrTampered))
	}
	want, err := hashRecord(rec)
	if err != nil || want != rec.Hash {
		return v.fail(fmt.Errorf("%w: record hash", ErrTampered))
	}
	v.count = expected
	v.previous = rec.Hash
	v.lastFormat = rec.FormatVersion
	return nil
}

// Finish reports whether verification completed successfully.
func (v *Verifier) Finish() error {
	if v == nil {
		return ErrUnavailable
	}
	return v.failed
}

// Head returns the final verified sequence and hash. ok is false for an empty
// chain or after a verification failure.
func (v *Verifier) Head() (sequence uint64, hash string, ok bool) {
	if v == nil || v.failed != nil || v.count == 0 {
		return 0, "", false
	}
	return v.count, v.previous, true
}

func (v *Verifier) fail(err error) error {
	v.failed = err
	return err
}
