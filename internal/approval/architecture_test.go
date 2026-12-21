package approval

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestApprovalImportsStayNarrow keeps the approval manager separate from the
// HTTP API, request authorization and execution. It may use the trusted
// registry metadata, the typed policy decision, authentication identity,
// canonical encoding and the audit ledger. It must not import HTTP, the API,
// authz, executor or storage and network packages.
func TestApprovalImportsStayNarrow(t *testing.T) {
	const module = "github.com/MuhammadBilal561/sentinelapi/internal/"
	allowed := map[string]bool{
		module + "audit":     true,
		module + "authn":     true,
		module + "canonical": true,
		module + "policy":    true,
		module + "registry":  true,
		"container/heap":     true,
		"context":            true,
		"crypto/rand":        true,
		"crypto/sha256":      true,
		"encoding/hex":       true,
		"encoding/json":      true,
		"errors":             true,
		"fmt":                true,
		"io":                 true,
		"sort":               true,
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
				t.Errorf("%s imports %s, which the approval package may not use", name, path)
			}
		}
	}
}
