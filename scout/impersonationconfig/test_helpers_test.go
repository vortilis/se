// test_helpers_test.go pins that VorPilot Server's production code never uses the core's
// test helpers: the access ForTesting registries serve fixed
// bindings. The core pins the same for itself (internal/boundary); it carries
// no test caller credential outside tests.
package impersonationconfig

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestSE_UsesNoCoreTestHelpersInProduction(t *testing.T) {
	helpers := map[string]bool{
		"NewGrantedRegistryForTesting": true, "NewMutableGrantedRegistryForTesting": true,
	}
	// scout/, the root of this module; resolved, as the build may reach it through the
	// core's overlay symlink and WalkDir does not follow a symlinked root.
	root, err := filepath.EvalSymlinks("..")
	if err != nil {
		t.Fatal(err)
	}
	var naming []string
	files := 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		ast.Inspect(file, func(node ast.Node) bool {
			if sel, ok := node.(*ast.SelectorExpr); ok && helpers[sel.Sel.Name] {
				rel, _ := filepath.Rel(root, path)
				naming = append(naming, filepath.ToSlash(rel)+": "+sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("walked %d production files under %s: the walk missed VorPilot Server's packages", files, root)
	}
	if len(naming) > 0 {
		t.Errorf("Server production code uses the core's test helpers: %v", naming)
	}
}
