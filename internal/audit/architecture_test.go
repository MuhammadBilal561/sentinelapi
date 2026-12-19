package audit

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestAuditImportsStayNarrow keeps the audit ledger independent of every
// decision-maker and output channel. It may use only canonical encoding, the
// standard library and no HTTP, API, authentication, authorization, policy,
// registry, approval or executor code.
func TestAuditImportsStayNarrow(t *testing.T) {
	const module = "github.com/MuhammadBilal561/sentinelapi/internal/"
	allowed := map[string]bool{
		module + "canonical": true,
		"context":            true,
		"crypto/sha256":      true,
		"encoding/hex":       true,
		"encoding/json":      true,
		"errors":             true,
		"fmt":                true,
		"strconv":            true,
		"sync":               true,
		"time":               true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("cannot list package files: %v", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !allowed[path] {
				t.Errorf("%s imports %s, which the audit package may not use", name, path)
			}
		}
	}
}
