package agents

import (
	"errors"
	"strings"
)

// LoadKind classifies why the agent configuration failed to load.
type LoadKind int

const (
	// KindFile: the file could not be opened or read, is not a regular file, or
	// is larger than MaxFileBytes.
	KindFile LoadKind = iota + 1
	// KindSyntax: not acceptable strict JSON (malformed, duplicate keys, over a
	// parser limit, bad UTF-8).
	KindSyntax
	// KindStructure: valid JSON with the wrong layout: unknown or missing
	// fields, wrong types, too many agents.
	KindStructure
	// KindIdentity: an agent ID, key ID or key hash is malformed or repeated.
	KindIdentity
	// KindPermission: an agent's tool list is empty, repeats a tool, or names a
	// tool that is not registered.
	KindPermission
)

// String returns a stable lowercase name for the kind.
func (k LoadKind) String() string {
	switch k {
	case KindFile:
		return "file"
	case KindSyntax:
		return "syntax"
	case KindStructure:
		return "structure"
	case KindIdentity:
		return "identity"
	case KindPermission:
		return "permission"
	}
	return "unknown"
}

// LoadError describes why the configuration was refused. It is written for the
// operator, who owns the file. It never contains a token, a hash or any other
// value read from a credential field: values from the file are only ever shown
// when they are short identifiers made of a-z, 0-9 and underscore (see
// safeName), which a token or a hash can never be.
type LoadError struct {
	Kind LoadKind
	// Where is a short location such as agents[1].keys[0].hash.
	Where string
	// Msg is a fixed description of the problem.
	Msg string
	// Err is the underlying cause, if any.
	Err error
}

// Error implements error.
func (e *LoadError) Error() string {
	var b strings.Builder
	b.WriteString("agents: ")
	if e.Where != "" {
		b.WriteString(e.Where)
		b.WriteString(": ")
	}
	b.WriteString(e.Msg)
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the underlying cause.
func (e *LoadError) Unwrap() error { return e.Err }

func loadErr(kind LoadKind, where, msg string) *LoadError {
	return &LoadError{Kind: kind, Where: where, Msg: msg}
}

// AsLoadError reports whether err is, or wraps, a *LoadError.
func AsLoadError(err error) (*LoadError, bool) {
	var le *LoadError
	return le, errors.As(err, &le)
}

// safeName returns s quoted if it is a short plain identifier (a-z, 0-9, _ and
// .), and a fixed placeholder otherwise. Tokens contain upper-case letters and
// hashes contain a colon, and both are longer than the limit, so neither can be
// echoed by accident.
func safeName(s string) string {
	if s == "" || len(s) > 40 {
		return "<not shown>"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' {
			return "<not shown>"
		}
	}
	return `"` + s + `"`
}

// oneLine flattens an underlying error onto one bounded line so a multi-line
// operating-system message cannot break a log record.
func oneLine(err error) error {
	const max = 400
	s := strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\n", " ; ")), " ")
	if len(s) > max {
		s = s[:max] + "..."
	}
	return &lineError{msg: s, err: err}
}

type lineError struct {
	msg string
	err error
}

func (l *lineError) Error() string { return l.msg }
func (l *lineError) Unwrap() error { return l.err }
