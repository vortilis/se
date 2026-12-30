// identity_callsites_test.go pins who in VorPilot Server may set an
// identity on a context: only the OIDC guard gives a
// context a verified token's identity, after it has checked the token, and
// nothing here marks an informer identity — that mark switches the visibility
// gate off, and only the core's informer package sets it. The core pins the
// same functions for its own tree (internal/identity/context_callsites_test.go)
// but cannot see this one.
package oidc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIdentitySetters_CallSites(t *testing.T) {
	allowed := map[string][]string{
		"ContextWithVerifiedToken":    {"oidc/guard.go"},
		"ContextWithInformerIdentity": {},
		"IsInformerIdentity":          {},
		// Tests only: production code gets a verified identity from the guard.
		"ContextWithVerifiedIdentity": {},
	}
	// The package runs from the core's overlay link (or a copy of this tree in
	// a build snapshot): resolve the link, or the walk would stop at it.
	root, err := filepath.Abs("..")
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == "testdata" || (strings.HasPrefix(name, ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "identity" {
				if _, pinned := allowed[selector.Sel.Name]; pinned {
					found[selector.Sel.Name] = append(found[selector.Sel.Name], filepath.ToSlash(rel))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range allowed {
		got := slices.Compact(slices.Sorted(slices.Values(found[name])))
		if !slices.Equal(got, want) {
			t.Errorf("identity.%s is used in %v, want exactly %v: a verified token's identity is the guard's, an informer identity the core informer's", name, got, want)
		}
	}
}
