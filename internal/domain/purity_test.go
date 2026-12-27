package domain_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestDomainPackagePurity(t *testing.T) {
	// Explicit stdlib allowlist: internal/domain must stay pure with zero I/O, exec, net, or YAML deps.
	allowedImports := map[string]bool{
		"encoding/json": true,
		"fmt":           true,
		"maps":          true,
		"math":          true,
		"net/netip":     true,
		"path":          true,
		"regexp":        true,
		"slices":        true,
		"strconv":       true,
		"strings":       true,
		"time":          true,
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read domain dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		path := filepath.Clean(name)
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, imp := range f.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import %s in %s: %v", imp.Path.Value, path, err)
			}
			if !allowedImports[impPath] {
				t.Errorf("%s imports non-allowlisted package %q (add only pure stdlib packages to TestDomainPackagePurity)", path, impPath)
			}
		}
	}
	if checked < 6 {
		t.Fatalf("expected at least 6 domain source files to inspect, got %d", checked)
	}
}
