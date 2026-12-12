package authn

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestAuthnImportsStayNarrow keeps authentication separate from everything
// else: it may use only a small part of the standard library, and no package of
// this module, so it cannot reach tools, permissions, the registry, HTTP,
// configuration or execution.
func TestAuthnImportsStayNarrow(t *testing.T) {
	allowed := map[string]bool{
		"crypto/sha256": true, "crypto/subtle": true, "encoding/base64": true, "encoding/hex": true,
		"errors": true, "fmt": true, "io": true, "strings": true,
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
				t.Errorf("%s imports %s; authn may only use %v", name, path, keys(allowed))
			}
		}
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
