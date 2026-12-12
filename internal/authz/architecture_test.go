package authz

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestAuthzImportsStayNarrow keeps authorization separate from credentials and
// from execution. It may use the standard library's errors and fmt, and the
// authn package for the Principal type. It must not reach the registry (the
// grants are checked against it elsewhere), HTTP, configuration, policy,
// approval, audit, storage or execution.
func TestAuthzImportsStayNarrow(t *testing.T) {
	const authnPath = "github.com/MuhammadBilal561/sentinelapi/internal/authn"
	allowed := map[string]bool{"errors": true, "fmt": true, authnPath: true}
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
				t.Errorf("%s imports %s; authz may only import errors, fmt and authn", name, path)
			}
		}
	}
}
