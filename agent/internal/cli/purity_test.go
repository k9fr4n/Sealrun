package cli

// Agent purity proof (issue #41): the sealrun agent binary's
// transitive repository import graph contains no D-Bus
// client, no SCM binding and no os/exec, and opens no
// listening socket. The sensitive path reaches only the
// typed helper client (helperclient/helperipc) and the
// servicerestart executor; the privileged helper's backend
// package is never imported by the agent.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const purityModulePrefix = "github.com/k9fr4n/sealrun/"

func TestAgentBinaryPurity(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))

	roots := []string{purityModulePrefix + "agent/cmd/sealrun"}
	seen := map[string]bool{}
	queue := append([]string(nil), roots...)
	forbiddenTokens := []string{
		"RestartUnit",
		"OpenSCManager",
		"OpenServiceW",
		"ControlService",
		`"StartServiceW"`,
		"ChangeServiceConfig",
		"system_bus_socket",
		"advapi32",
		"CreateNamedPipe",
		"net.Listen",
		"ListenUnix",
		"org/" + "exec",
	}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		if path == purityModulePrefix+"agent/internal/helper" {
			t.Errorf("agent graph reaches the privileged helper backend package %s", path)
		}
		if !strings.HasPrefix(path, purityModulePrefix) {
			continue
		}
		rel := strings.TrimPrefix(path, purityModulePrefix)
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
			filePath := filepath.Join(dir, name)
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			for _, imp := range parsed.Imports {
				importPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if importPath == "os/"+"exec" {
					t.Errorf("%s/%s imports os/exec", rel, name)
				}
				if strings.HasPrefix(importPath, purityModulePrefix) {
					queue = append(queue, importPath)
				}
			}
			content, err := os.ReadFile(filePath)
			if err != nil {
				t.Fatalf("read %s: %v", filePath, err)
			}
			for _, tokenText := range forbiddenTokens {
				// Amendment F' (issue #43): the winservice
				// host package binds the service dispatcher
				// in advapi32 to RECEIVE control for the
				// agent's own service. That is hosting, not
				// controlling other services: the tokens
				// that would let the agent start/stop/
				// control a service remain forbidden
				// everywhere, this package included.
				if tokenText == "advapi32" && rel == "agent/internal/winservice" {
					continue
				}
				if strings.Contains(string(content), tokenText) {
					t.Errorf("%s/%s contains forbidden agent token %q", rel, name, tokenText)
				}
			}
		}
	}
	// Sanity: the walk really reached the sensitive wiring,
	// so the absence above is meaningful (the executor and
	// the typed client are in the agent binary; the backend
	// package is not).
	for _, want := range []string{
		purityModulePrefix + "agent/internal/cli",
		purityModulePrefix + "agent/internal/servicerestart",
		purityModulePrefix + "agent/internal/helperclient",
		purityModulePrefix + "agent/internal/helperipc",
		purityModulePrefix + "agent/internal/jobs",
		purityModulePrefix + "agent/internal/jobstate",
	} {
		if !seen[want] {
			t.Errorf("agent graph did not reach %s", want)
		}
	}
}
