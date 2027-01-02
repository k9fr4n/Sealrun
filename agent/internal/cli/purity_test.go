package cli

// Agent purity proof (issues #41 and #61): the sealrun agent
// binary's transitive repository import graph contains no
// os/exec and opens no listening socket. The read-only
// service-inventory D-Bus client and SCM query bindings are
// confined to the serviceinventory package (pinned tokens
// below), the process.list token lookup to the processlist
// package, and the software.inventory registry reads to the
// softwareinventory package; every service-control token stays
// forbidden in every agent package, serviceinventory included. The
// sensitive path reaches only the typed helper client
// (helperclient/helperipc) and the servicerestart executor;
// the privileged helper's backend package is never imported
// by the agent.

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

const purityModulePrefix = "github.com/sealrun/sealrun-agent/"

func TestAgentBinaryPurity(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))

	roots := []string{purityModulePrefix + "agent/cmd/sealrun"}
	seen := map[string]bool{}
	queue := append([]string(nil), roots...)
	// Control tokens are forbidden in every agent package,
	// including serviceinventory: they would let the agent
	// change service state.
	forbiddenTokens := []string{
		"RestartUnit",
		"StartUnit",
		"StopUnit",
		"KillUnit",
		"QueueSignalUnit",
		"StartTransientUnit",
		"EnableUnitFiles",
		"DisableUnitFiles",
		"MaskUnitFiles",
		"UnmaskUnitFiles",
		"DeleteService",
		"ControlService",
		`"StartServiceW"`,
		"ChangeServiceConfig",
		"CreateNamedPipe",
		"net.Listen",
		"ListenUnix",
		"org/" + "exec",
		// Update-mutation entry points are forbidden in
		// every agent package, updatespending included: the
		// pending search is the only update operation the
		// agent may perform.
		"CreateUpdateDownloader",
		"CreateUpdateInstaller",
		"BeginDownload",
		"BeginInstall",
		"AcceptEula",
		"CopyFromCache",
		// Key-access and session-token entry points are
		// forbidden in every agent package: certificates
		// are inventoried by metadata and a size-only
		// property probe, sessions by enumeration only.
		"CryptAcquireCertificatePrivateKey",
		"NCryptExportKey",
		"PFXExport",
		"WTSQueryUserToken",
		"CertExportCertificate",
		"CryptExportKey",
		// Termination entry points are forbidden in every
		// agent package (issue #71): the agent proves identity
		// read-only and never acts on a process. The scoped
		// spellings are deliberate: the helperipc operation
		// constant, the serve shutdown signal handling and the
		// jobstate lock liveness probe are merged agent code
		// whose spellings the bare tokens would falsely fire
		// on, so the list pins the invocation shapes instead.
		// The bare "syscall.Kill(" token stays out for the
		// same reason: jobstate's merged lock_unix.go probes
		// liveness with syscall.Kill(pid, 0), so only the
		// SIGTERM/SIGKILL invocation shapes are pinned.
		// ".Signal(" and "FindProcess" have no merged agent
		// uses and are pinned bare (iteration 3).
		`"TerminateProcess"`,
		"EnumWindows",
		"PostMessageW",
		"syscall.Kill(pid, syscall.SIGTERM",
		"syscall.Kill(pid, syscall.SIGKILL",
		"syscall.SIGKILL",
		"Kill(int(pid), sig)",
		".Signal(",
		"FindProcess",
	}
	// Read-only inventory tokens are allowed only inside the
	// serviceinventory package: the pinned system-bus socket,
	// the SCM library name, and the query entry points the
	// backend opens with query-only masks.
	readOnlyTokens := []string{
		"OpenSCManager",
		"OpenServiceW",
		"system_bus_socket",
		"advapi32",
		"ole32",
		"oleaut32",
		"netapi32.dll",
		"tbs.dll",
		"crypt32.dll",
		"wtsapi32.dll",
		"wevtapi.dll",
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
				if strings.Contains(string(content), tokenText) {
					t.Errorf("%s/%s contains forbidden agent token %q", rel, name, tokenText)
				}
			}
			for _, tokenText := range readOnlyTokens {
				if !strings.Contains(string(content), tokenText) {
					continue
				}
				// Amendment F' (issue #43): the winservice
				// host package binds the service dispatcher
				// in advapi32 to RECEIVE control for the
				// agent's own service. That is hosting, not
				// controlling other services.
				if tokenText == "advapi32" && rel == "agent/internal/winservice" {
					continue
				}
				// The process.list token lookup binds the
				// same library for read-only account queries.
				if tokenText == "advapi32" && rel == "agent/internal/commands/processlist" {
					continue
				}
				// The software.inventory registry reads bind
				// the same library for query-only key access.
				if tokenText == "advapi32" && rel == "agent/internal/commands/softwareinventory" {
					continue
				}
				// The updates.pending search binds the three
				// pinned libraries for read-only queries only.
				if (tokenText == "advapi32" || tokenText == "ole32" || tokenText == "oleaut32") && rel == "agent/internal/commands/updatespending" {
					continue
				}
				// The updates.install admission probe binds
				// the system-bus socket for a read-only
				// activatable-name query only (issue #72).
				if tokenText == "system_bus_socket" && rel == "agent/internal/commands/updatesinstall" {
					continue
				}
				// The security.posture checks bind the same
				// query-only libraries plus netapi32/tbs for
				// the admin count and TPM device info.
				if (tokenText == "advapi32" || tokenText == "ole32" || tokenText == "oleaut32" ||
					tokenText == "netapi32.dll" || tokenText == "tbs.dll") && rel == "agent/internal/commands/securityposture" {
					continue
				}
				// The certificates and session inventories
				// bind their store/session libraries for
				// read-only queries only.
				if tokenText == "crypt32.dll" && rel == "agent/internal/commands/certificatesinventory" {
					continue
				}
				if tokenText == "wtsapi32.dll" && rel == "agent/internal/commands/sessionlist" {
					continue
				}
				// The log query binds the Event Log library
				// for read-only queries only.
				if tokenText == "wevtapi.dll" && rel == "agent/internal/commands/logsquery" {
					continue
				}
				if rel != "agent/internal/commands/serviceinventory" {
					t.Errorf("%s/%s contains read-only inventory token %q outside the serviceinventory package", rel, name, tokenText)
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
		purityModulePrefix + "agent/internal/commands/processterminate",
		purityModulePrefix + "agent/internal/commands/processlist",
		purityModulePrefix + "agent/internal/commands/serviceinventory",
		purityModulePrefix + "agent/internal/commands/softwareinventory",
		purityModulePrefix + "agent/internal/commands/certificatesinventory",
		purityModulePrefix + "agent/internal/commands/securityposture",
		purityModulePrefix + "agent/internal/commands/sessionlist",
		purityModulePrefix + "agent/internal/commands/logsquery",
		purityModulePrefix + "agent/internal/commands/updatespending",
		purityModulePrefix + "agent/internal/commands/updatesinstall",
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
