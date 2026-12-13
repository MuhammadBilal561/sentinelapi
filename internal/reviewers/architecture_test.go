package reviewers

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestReviewerImportsStayNarrow(t *testing.T) {
	const module = "github.com/MuhammadBilal561/sentinelapi/internal/"
	allowed := map[string]bool{
		module + "authn":     true,
		module + "canonical": true,
		"bytes":              true,
		"crypto/subtle":      true,
		"encoding/base64":    true,
		"encoding/hex":       true,
		"encoding/json":      true,
		"errors":             true,
		"fmt":                true,
		"io":                 true,
		"os":                 true,
		"sort":               true,
		"strings":            true,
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
				t.Errorf("%s imports %s, which the reviewer package may not use", name, path)
			}
		}
	}
}
