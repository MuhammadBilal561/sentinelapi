package ownership

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOwnershipImportsStayNarrow(t *testing.T) {
	const module = "github.com/MuhammadBilal561/sentinelapi/internal/"
	allowed := map[string]bool{
		module + "canonical":             true,
		module + "policy":                true,
		module + "registry":              true,
		"bytes":                          true,
		"context":                        true,
		"crypto/tls":                     true,
		"crypto/x509":                    true,
		"database/sql":                   true,
		"encoding/json":                  true,
		"errors":                         true,
		"fmt":                            true,
		"io":                             true,
		"net/netip":                      true,
		"net/url":                        true,
		"os":                             true,
		"sort":                           true,
		"strconv":                        true,
		"strings":                        true,
		"time":                           true,
		"github.com/jackc/pgx/v5":        true,
		"github.com/jackc/pgx/v5/stdlib": true,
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
				t.Errorf("%s imports %s, which the ownership package may not use", name, path)
			}
		}
	}
}
