package policy

import (
	"errors"
	"strings"
)

// Sentinel errors classify policy failures. Use errors.Is.
var (
	// ErrInvalidConfig means an in-memory or parsed policy configuration is
	// structurally valid JSON but violates a policy rule.
	ErrInvalidConfig = errors.New("policy: invalid policy configuration")

	// ErrInvalidConfigJSON means the policy configuration is not acceptable
	// strict JSON, including duplicate keys and parser limits.
	ErrInvalidConfigJSON = errors.New("policy: invalid policy configuration JSON")

	// ErrConfigFile means the policy configuration file could not be opened or
	// read, is not a regular file, or exceeds the file-size limit.
	ErrConfigFile = errors.New("policy: policy configuration file error")
)

// LoadKind classifies why a policy configuration was refused.
type LoadKind int

const (
	// KindFile: the file could not be opened or read, is not a regular file, or
	// is larger than MaxFileBytes.
	KindFile LoadKind = iota + 1
	// KindSyntax: not acceptable strict JSON, including duplicate keys and
	// parser limits.
	KindSyntax
	// KindStructure: valid JSON with the wrong layout or a repeated mapping.
	KindStructure
	// KindIdentity: an agent ID, tool name, tenant ID or argument field name is
	// malformed.
	KindIdentity
	// KindPermission: a tool mapping cannot be checked against a registry, or
	// names a tool that is not registered.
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

// LoadError describes why a policy configuration was refused. It is written
// for the operator. It contains a fixed message and a location, never a tenant
// ID, an agent ID, a tool name or any other value read from the file.
type LoadError struct {
	Kind LoadKind
	// Where is a short location such as agents[1].allowed_tenants[0].
	Where string
	// Msg is a fixed description of the problem.
	Msg string
	// Err is the underlying cause, if any.
	Err error
}

// Error implements error.
func (e *LoadError) Error() string {
	var b strings.Builder
	b.WriteString("policy: ")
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

// Is reports whether err matches one of the package's sentinel errors.
func (e *LoadError) Is(target error) bool {
	switch e.Kind {
	case KindFile:
		return target == ErrConfigFile
	case KindSyntax:
		return target == ErrInvalidConfigJSON
	default:
		return target == ErrInvalidConfig
	}
}

func loadErr(kind LoadKind, where, msg string) *LoadError {
	return &LoadError{Kind: kind, Where: where, Msg: msg}
}

// AsLoadError reports whether err is, or wraps, a *LoadError.
func AsLoadError(err error) (*LoadError, bool) {
	var le *LoadError
	return le, errors.As(err, &le)
}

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
