// Package audit implements SentinelAPI's append-only, hash-chained audit
// ledger with in-memory and optional durable backends.
//
// The ledger records fixed, typed security events. It never accepts free-form
// messages, request bodies, argument values, credentials or other sensitive
// data. Every record is linked to its predecessor by a SHA-256 hash over a
// domain-separated, deterministic encoding of the record. Modifying a record,
// inserting one, reordering supplied records, or removing a record that leaves
// a sequence gap breaks the chain and is detected by Verify. Removing records
// from the end leaves a shorter valid prefix, which Verify alone cannot detect
// without an independently trusted expected head or length.
//
// # What this package guarantees, and what it does not
//
// Appends and reads are safe for concurrent use, records are copied on read,
// and the chain is verified from the fixed genesis hash. The ledger is only
// tamper-EVIDENT: someone who can rewrite both the records and the head hash
// they are compared against can construct a different valid chain. Durable
// backends persist records and head state, but this package provides no
// external anchoring or protection against database-administrator compromise.
//
// This package does not import HTTP, authentication, authorization, policy,
// registry or executor code. It records events; it does not decide them.
package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MaxCapacity is the largest number of records one Ledger can hold.
const MaxCapacity = 100_000

// Config configures a Ledger.
type Config struct {
	// Capacity is the maximum number of records retained. It must be positive
	// and at most MaxCapacity.
	Capacity int

	// Now supplies the trusted timestamp for appended records. It defaults to
	// time.Now when nil. Tests may inject a fixed clock.
	Now func() time.Time

	// Backend, when non-nil, supplies durable append and read behavior. The
	// in-memory fields are then unused.
	Backend Backend
}

// Ledger is an append-only, concurrency-safe audit ledger. Obtain one from
// New. The zero value and a nil *Ledger are unusable and refuse operations.
type Ledger struct {
	mu       sync.Mutex
	capacity int
	now      func() time.Time
	backend  Backend
	records  []Record
}

// New returns an empty Ledger.
func New(c Config) (*Ledger, error) {
	if c.Backend == nil && (c.Capacity <= 0 || c.Capacity > MaxCapacity) {
		return nil, fmt.Errorf("%w: capacity must be between 1 and %d", ErrInvalidConfig, MaxCapacity)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Ledger{capacity: c.Capacity, now: c.Now, backend: c.Backend}, nil
}

// Append validates ev, timestamps it with the ledger clock and appends one
// record. It returns ErrFull when capacity is reached and ErrInvalidEvent for
// an event with missing, malformed or inappropriate metadata. On failure no
// record is added.
func (l *Ledger) Append(ev Event) (Record, error) {
	return l.AppendContext(context.Background(), ev)
}

// AppendContext is Append with cancellation for durable backends.
func (l *Ledger) AppendContext(ctx context.Context, ev Event) (Record, error) {
	if l == nil {
		return Record{}, ErrUnavailable
	}
	if l.backend != nil {
		if !l.backend.Available() {
			return Record{}, ErrUnavailable
		}
		return l.backend.AppendContext(ctx, ev)
	}
	if l.now == nil {
		return Record{}, ErrUnavailable
	}
	if err := ev.Validate(); err != nil {
		return Record{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.records) >= l.capacity {
		return Record{}, ErrFull
	}
	now := l.now()
	if now.IsZero() {
		return Record{}, ErrClock
	}
	rec := Record{
		Sequence: uint64(len(l.records)) + 1,
		At:       now.UTC(),
		Event:    ev,
	}
	if len(l.records) == 0 {
		rec.PreviousHash = GenesisHash
	} else {
		rec.PreviousHash = l.records[len(l.records)-1].Hash
	}
	hash, err := hashRecord(rec)
	if err != nil {
		return Record{}, fmt.Errorf("%w: cannot encode record", ErrInvalidEvent)
	}
	rec.Hash = hash
	l.records = append(l.records, rec)
	return rec, nil
}

// Snapshot returns a copy of every record in append order. It is for the
// in-memory backend; durable callers must use SnapshotContext.
func (l *Ledger) Snapshot() []Record {
	if l != nil && l.backend != nil {
		panic("audit: durable ledger requires SnapshotContext")
	}
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Record(nil), l.records...)
}

// SnapshotContext returns every record in append order for durable backends.
func (l *Ledger) SnapshotContext(ctx context.Context) ([]Record, error) {
	if l == nil {
		return nil, ErrUnavailable
	}
	if l.backend != nil {
		return l.backend.SnapshotContext(ctx)
	}
	return l.Snapshot(), nil
}

// Head returns a copy of the newest record. ok is false for an empty ledger.
// It is for the in-memory backend; durable callers must use HeadContext.
func (l *Ledger) Head() (Record, bool) {
	if l != nil && l.backend != nil {
		panic("audit: durable ledger requires HeadContext")
	}
	if l == nil {
		return Record{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.records) == 0 {
		return Record{}, false
	}
	return l.records[len(l.records)-1], true
}

// HeadContext returns the newest durable record.
func (l *Ledger) HeadContext(ctx context.Context) (Record, bool, error) {
	if l == nil {
		return Record{}, false, ErrUnavailable
	}
	if l.backend != nil {
		return l.backend.HeadContext(ctx)
	}
	head, ok := l.Head()
	return head, ok, nil
}

// Len returns the number of records. It is for the in-memory backend; durable
// callers must use LenContext.
func (l *Ledger) Len() int {
	if l != nil && l.backend != nil {
		panic("audit: durable ledger requires LenContext")
	}
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.records)
}

// LenContext returns the durable record count.
func (l *Ledger) LenContext(ctx context.Context) (int, error) {
	if l == nil {
		return 0, ErrUnavailable
	}
	if l.backend != nil {
		return l.backend.LenContext(ctx)
	}
	return l.Len(), nil
}

// Capacity returns the configured maximum number of records.
func (l *Ledger) Capacity() int {
	if l == nil {
		return 0
	}
	return l.capacity
}

// Verify checks the ledger's sequence numbers, timestamps, event metadata,
// previous hashes and record hashes.
func (l *Ledger) Verify() error {
	return l.VerifyContext(context.Background())
}

// VerifyContext checks the complete durable chain and its authoritative head.
func (l *Ledger) VerifyContext(ctx context.Context) error {
	if l == nil {
		return ErrUnavailable
	}
	if l.backend != nil {
		return l.backend.VerifyContext(ctx)
	}
	return Verify(l.Snapshot())
}

// Verify checks the integrity and internal consistency of the supplied records.
// It requires sequence numbers to start at 1 and be contiguous, timestamps to
// be UTC, the first previous hash to equal GenesisHash, and every stored hash
// to match a fresh computation. Modification, insertion, reordering, and an
// omission that leaves a sequence gap are reported as ErrTampered.
//
// A valid prefix of a chain remains valid: when records are removed from the
// end, Verify cannot detect the truncation unless the caller independently
// trusts the expected head, length or checkpoint. Verify also cannot protect
// against an attacker who replaces both the entire chain and the trusted head.
func Verify(records []Record) error {
	previous := GenesisHash
	for i := range records {
		rec := records[i]
		if rec.Sequence != uint64(i)+1 {
			return fmt.Errorf("%w: sequence", ErrTampered)
		}
		if rec.At.IsZero() || rec.At.Location() != time.UTC {
			return fmt.Errorf("%w: timestamp", ErrTampered)
		}
		if err := rec.Event.Validate(); err != nil {
			return fmt.Errorf("%w: event metadata", ErrTampered)
		}
		if rec.PreviousHash != previous {
			return fmt.Errorf("%w: previous hash", ErrTampered)
		}
		if !validHash(rec.Hash) {
			return fmt.Errorf("%w: hash format", ErrTampered)
		}
		want, err := hashRecord(rec)
		if err != nil || want != rec.Hash {
			return fmt.Errorf("%w: record hash", ErrTampered)
		}
		previous = rec.Hash
	}
	return nil
}

var (
	// ErrUnavailable means the Ledger is nil or was not constructed by New.
	ErrUnavailable = errors.New("audit: ledger unavailable")

	// ErrInvalidConfig means a Config field is outside its allowed range.
	ErrInvalidConfig = errors.New("audit: invalid configuration")

	// ErrInvalidEvent means event metadata is missing, malformed or not allowed
	// for the event type.
	ErrInvalidEvent = errors.New("audit: invalid event")

	// ErrFull means the ledger has reached its configured capacity.
	ErrFull = errors.New("audit: ledger capacity reached")

	// ErrClock means the trusted clock returned the zero time.
	ErrClock = errors.New("audit: clock returned an invalid time")

	// ErrTampered means a chain failed verification.
	ErrTampered = errors.New("audit: chain verification failed")
)
