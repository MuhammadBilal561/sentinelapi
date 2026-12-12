package executor

import (
	"fmt"
	"reflect"
)

// MaxIDLen is the longest accepted executor ID.
const MaxIDLen = 64

// Registration binds one exact executor ID to an implementation.
type Registration struct {
	ID       string
	Executor Executor
}

// Registry maps exact executor IDs to implementations. It is immutable after
// NewRegistry and safe for concurrent lookups. The zero value and a nil
// *Registry contain no executors and fail closed.
type Registry struct {
	executors map[string]Executor // never modified after construction
}

// NewRegistry builds an immutable registry. It rejects an invalid or empty ID,
// a nil implementation, and an ID registered more than once, and returns no
// registry when any registration is bad. An empty registration list is valid
// and contains no executors: every lookup then fails closed.
func NewRegistry(registrations ...Registration) (*Registry, error) {
	executors := make(map[string]Executor, len(registrations))
	for _, r := range registrations {
		if !validID(r.ID) {
			return nil, fmt.Errorf("%w: must be 1-%d lowercase dot-separated segments such as mock.orders",
				ErrInvalidExecutorID, MaxIDLen)
		}
		if isNilExecutor(r.Executor) {
			return nil, fmt.Errorf("%w: %s", ErrNilExecutor, r.ID)
		}
		if _, dup := executors[r.ID]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateExecutor, r.ID)
		}
		executors[r.ID] = r.Executor
	}
	return &Registry{executors: executors}, nil
}

// Len returns the number of registered executors.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.executors)
}

// Has reports whether id is registered. The comparison is exact and
// case-sensitive.
func (r *Registry) Has(id string) bool {
	if r == nil {
		return false
	}
	_, ok := r.executors[id]
	return ok
}

// Lookup returns the implementation registered for exactly id. It returns
// ErrUnknownExecutor when id is not registered, including for a nil registry.
// There is no prefix, case-insensitive or default fallback.
func (r *Registry) Lookup(id string) (Executor, error) {
	if r == nil {
		return nil, ErrUnknownExecutor
	}
	e, ok := r.executors[id]
	if !ok {
		return nil, ErrUnknownExecutor
	}
	return e, nil
}

// isNilExecutor reports whether e has no implementation, including an
// interface that holds a typed-nil value. Reflection is used only by the
// nil check below and never loads or invokes code.
func isNilExecutor(e Executor) bool {
	if e == nil {
		return true
	}
	return isNilValue(reflect.ValueOf(e))
}

// isNilValue reports whether v holds a nil value of a nil-capable kind. It
// deliberately ignores non-nilable kinds so callers cannot panic with IsNil.
func isNilValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Ptr, reflect.Slice, reflect.UnsafePointer:
		return v.IsNil()
	}
	return false
}

// validID reports whether s is a lowercase dot-separated identifier: 1 to
// MaxIDLen characters, one or more segments, each starting with a lowercase
// ASCII letter and continuing with lowercase ASCII letters, digits or
// underscores.
func validID(s string) bool {
	if len(s) == 0 || len(s) > MaxIDLen {
		return false
	}
	segmentStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if segmentStart {
				return false // leading dot or empty segment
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
	return !segmentStart // must not end with a dot
}
