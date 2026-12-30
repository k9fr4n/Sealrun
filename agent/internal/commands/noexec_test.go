package commands_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// forbiddenImport is the no-shell import path, held only as data for the
// check below and never imported by any file under agent/.
const forbiddenImport = "os/" + "exec"

// TestNoShellImports walks every .go file under agent/ (located via
// runtime.Caller, not the working directory), parses imports with
// go/parser in ImportsOnly mode, and fails if any file imports the
// forbidden package. The promise is binary-wide, so this covers the
// whole agent tree, not only the commands tree.
func TestNoShellImports(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// thisFile is agent/internal/commands/noexec_test.go; the agent
	// root is two directories up from the commands directory.
	agentRoot := filepath.Join(filepath.Dir(thisFile), "..", "..")
	agentRoot = filepath.Clean(agentRoot)

	files := 0
	err := filepath.WalkDir(agentRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			// The packaging smoke tool (agent/cmd/
			// sealrun-smokeprovision) is a TEST-ONLY fixture
			// built for the Windows packaging smoke and
			// never installed (the MSI ships sealrun.exe
			// and sealrun-helper.exe only); its standard-
			// user probe legitimately shells out to sc.exe.
			// The shipped binaries' graphs stay covered by
			// this walk and by cli purity tests.
			if path == filepath.Join(agentRoot, "cmd", "sealrun-smokeprovision") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(entry.Name()) != ".go" {
			return nil
		}
		files++
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		for _, imp := range parsed.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return fmt.Errorf("import path in %s: %w", path, err)
			}
			if importPath == forbiddenImport {
				return fmt.Errorf("%s imports %s", path, forbiddenImport)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatalf("no .go files found under %s", agentRoot)
	}
}
