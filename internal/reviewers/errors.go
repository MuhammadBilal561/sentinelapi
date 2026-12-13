package reviewers

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrUnauthenticated = errors.New("reviewers: unauthenticated")
	ErrInvalidConfig   = errors.New("reviewers: invalid configuration")
)

// LoadKind classifies a reviewer configuration problem without exposing the
// contents of the file.
type LoadKind string

const (
	KindFile       LoadKind = "file"
	KindSyntax     LoadKind = "syntax"
	KindStructure  LoadKind = "structure"
	KindIdentity   LoadKind = "identity"
	KindPermission LoadKind = "permission"
)

// LoadError describes a reviewer configuration failure. It never contains a
// credential, secret hash, or other file content.
type LoadError struct {
	Kind  LoadKind
	Where string
	Msg   string
	Err   error
}

func (e *LoadError) Error() string {
	location := e.Where
	if location == "" {
		location = "$"
	}
	if e.Err != nil {
		return fmt.Sprintf("reviewers: %s: %s: %s: %v", e.Kind, location, e.Msg, e.Err)
	}
	return fmt.Sprintf("reviewers: %s: %s: %s", e.Kind, location, e.Msg)
}

func (e *LoadError) Unwrap() error { return e.Err }

func loadErr(kind LoadKind, where, msg string) *LoadError {
	return &LoadError{Kind: kind, Where: where, Msg: msg}
}

func oneLine(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", " ")
}
