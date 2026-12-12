package agents

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestAgentsImportsStayNarrow: the loader may use authn, authz, canonical and a
// few standard packages. It must not import the registry (it is handed a plain
// function instead), HTTP, config or anything that decides, stores or runs.
func TestAgentsImportsStayNarrow(t *testing.T) {
	const module = "github.com/MuhammadBilal561/sentinelapi/internal/"
	allowed := map[string]bool{
		module + "authn": true, module + "authz": true, module + "canonical": true,
		"bytes": true, "encoding/json": true, "errors": true, "fmt": true, "io": true, "os": true, "sort": true, "strings": true,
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
				t.Errorf("%s imports %s, which agents may not use", name, path)
			}
		}
	}
}
