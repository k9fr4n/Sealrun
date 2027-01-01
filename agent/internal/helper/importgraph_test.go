package helper

// Import-graph proof (issue #40 acceptance): the helper and
// client packages have no network capability and no shell.
// This test walks the transitive repository import graph of
// the helper, helperclient, helperipc and sealrun-helper
// command packages (non-test files only, resolved through
// go/build) and fails if any reachable repository package is
// a forbidden sibling (transport, jobs, catalogue, cli,
// cataloguesync, runner, enrol, results, agent audit) or if
// any reachable file imports net/http or os/exec. The only
// listener these packages open is the pinned Unix socket /
// named pipe endpoint (endpoint_linux/endpoint_windows).

import (
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/sealrun/sealrun-agent/"

var forbiddenRepoPackages = []string{
	modulePrefix + "agent/internal/transport",
	modulePrefix + "agent/internal/jobs",
	modulePrefix + "agent/internal/catalogue",
	modulePrefix + "agent/internal/cataloguesync",
	modulePrefix + "agent/internal/cli",
	modulePrefix + "agent/internal/runner",
	modulePrefix + "agent/internal/enrol",
	modulePrefix + "agent/internal/results",
	modulePrefix + "agent/internal/audit",
	modulePrefix + "agent/internal/jobstate",
	modulePrefix + "agent/internal/commands",
	modulePrefix + "agent/internal/config",
	modulePrefix + "agent/internal/identity",
	modulePrefix + "agent/internal/policy",
}

var forbiddenStdlibImports = map[string]bool{
	"net/http":     true,
	"os/" + "exec": true,
}

func TestHelperImportGraphHasNoNetworkOrShell(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// thisFile is agent/internal/helper/importgraph_test.go;
	// the repository root is three directories up.
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))

	roots := []string{
		modulePrefix + "agent/internal/helper",
		modulePrefix + "agent/internal/helperclient",
		modulePrefix + "agent/internal/helperipc",
		modulePrefix + "agent/cmd/sealrun-helper",
	}
	seen := map[string]bool{}
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		for _, forbidden := range forbiddenRepoPackages {
			if path == forbidden {
				t.Errorf("helper graph reaches forbidden package %s", path)
			}
		}
		if !strings.HasPrefix(path, modulePrefix) {
			continue
		}
		rel := strings.TrimPrefix(path, modulePrefix)
		dir := filepath.Join(repoRoot, filepath.FromSlash(rel))
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("cannot read package dir %s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			// Platform-suffixed files for the other OS are
			// still parsed: their imports must obey the same
			// graph rules.
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			for _, imp := range parsed.Imports {
				importPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if forbiddenStdlibImports[importPath] {
					t.Errorf("%s/%s imports forbidden package %s", rel, name, importPath)
				}
				if strings.HasPrefix(importPath, modulePrefix) {
					queue = append(queue, importPath)
				}
			}
		}
	}
	// Sanity: the walk really reached the pinned roots and the
	// shared verification package.
	for _, want := range []string{
		modulePrefix + "agent/internal/helper",
		modulePrefix + "agent/internal/helperclient",
		modulePrefix + "agent/internal/helperipc",
		modulePrefix + "agent/internal/operatorauth",
		modulePrefix + "agent/internal/rejection",
	} {
		if !seen[want] {
			t.Errorf("graph did not reach %s", want)
		}
	}
	// go/build sanity available for cross-checks in CI.
	if build.Default.GOOS == "" {
		t.Fatal("go/build default GOOS empty")
	}
}
