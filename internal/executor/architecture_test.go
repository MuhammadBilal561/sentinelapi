package executor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestExecutorImportsStayNarrow keeps execution isolated from HTTP, the
// registry, configuration and every facility the mocks must not use. Non-test
// code may import only context, encoding/json, errors and fmt. Reflection is
// allowed only in registry.go, where isNilExecutor uses it solely to detect
// typed-nil implementations. That excludes the network, the filesystem,
// processes, databases, dynamic loading and any other reflection use.
func TestExecutorImportsStayNarrow(t *testing.T) {
	allowed := map[string]bool{
		"context":       true,
		"encoding/json": true,
		"errors":        true,
		"fmt":           true,
	}
	allowedInFile := map[string]map[string]bool{
		"registry.go": {"reflect": true},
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
			if !allowed[path] && !allowedInFile[name][path] {
				t.Errorf("%s imports %s, which the executor package may not use", name, path)
			}
			if path == "reflect" && imp.Name != nil {
				t.Errorf("%s imports reflect as %s; aliases and dot imports are not allowed", name, imp.Name.Name)
			}
		}
	}
}

// TestReflectionIsLimitedToNilChecks ensures the one permitted reflection
// import is used only inside the nil-check helpers. Reflection must never
// become a way to discover, load or invoke an executor.
func TestReflectionIsLimitedToNilChecks(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "registry.go", nil, 0)
	if err != nil {
		t.Fatalf("parse registry.go: %v", err)
	}

	var helpers []*ast.FuncDecl
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && (fd.Name.Name == "isNilExecutor" || fd.Name.Name == "isNilValue") {
			helpers = append(helpers, fd)
		}
	}
	if len(helpers) == 0 {
		t.Fatal("registry.go must define the nil-check helpers")
	}

	used := false
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || ident.Name != "reflect" {
			return true
		}
		used = true
		for _, fd := range helpers {
			if sel.Pos() >= fd.Pos() && sel.End() <= fd.End() {
				return true
			}
		}
		t.Errorf("reflect is used at %s, outside the nil-check helpers", fset.Position(sel.Pos()))
		return true
	})
	if !used {
		t.Fatal("the nil-check helpers must use reflect to detect typed-nil values")
	}
}
