package packaging_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Amendment-E approximation contents: the live-system proofs
// that current CI cannot run (PID 1 systemd with the full
// hardening set, a live polkit grant, a real arm64 MSI
// install, packaged restart/rollback under installed
// supervision) are approximated by exact content pins on the
// shipped units, accounts, socket directory, failure hooks
// and smoke assertions. These tests pin the approximation
// surface so it cannot rot silently; they do not claim the
// live proof, and the production-status documentation names
// each residual.

func readPackagingFile(t *testing.T, rel string) string {
	t.Helper()
	parts := append([]string{repoRoot(t)}, strings.Split(rel, "/")...)
	data, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	return string(data)
}

func TestPhase3SocketDirectoryAndAccountsPinned(t *testing.T) {
	tmpfiles := readPackagingFile(t, "packaging/linux/tmpfiles.d/sealrun.conf")
	if !strings.Contains(tmpfiles, "d /run/sealrun-helper 0710 sealrun-helper sealrun -") {
		t.Errorf("tmpfiles does not pin the helper runtime dir (0710 sealrun-helper:sealrun):\n%s", tmpfiles)
	}
	sysusers := readPackagingFile(t, "packaging/linux/sysusers.d/sealrun.conf")
	for _, want := range []string{
		"u sealrun - \"Sealrun agent\" /var/lib/sealrun /usr/sbin/nologin",
		"u sealrun-helper - \"Sealrun helper\" /var/lib/sealrun-helper /usr/sbin/nologin",
		"g sealrun -",
		// The one cross-membership: the helper may chgrp
		// its socket (mode 0660) to the sealrun group.
		"m sealrun-helper sealrun",
	} {
		if !strings.Contains(sysusers, want) {
			t.Errorf("sysusers missing pinned line %q", want)
		}
	}
	if strings.Contains(sysusers, "m sealrun sealrun-helper") {
		t.Error("sysusers grants the agent membership in the helper group; the agent must never hold it")
	}
}

func TestPhase3SupervisionHooksPinned(t *testing.T) {
	// Linux: both long-running units route repeated failure
	// to the rollback unit; the rollback unit runs the
	// retained previous helper under the helper identity.
	for _, unit := range []string{
		"packaging/linux/systemd/sealrun.service",
		"packaging/linux/systemd/sealrun-helper.service",
	} {
		content := readPackagingFile(t, unit)
		if !strings.Contains(content, "OnFailure=sealrun-update-rollback.service") {
			t.Errorf("%s does not invoke the rollback unit on failure", unit)
		}
	}
	rollback := readPackagingFile(t, "packaging/linux/systemd/sealrun-update-rollback.service")
	for _, want := range []string{
		"ExecStart=/usr/lib/sealrun/prev/sealrun-helper update-rollback",
		"ConditionPathExists=/usr/lib/sealrun/prev/sealrun-helper",
		"User=sealrun-helper",
	} {
		if !strings.Contains(rollback, want) {
			t.Errorf("rollback unit missing pinned line %q", want)
		}
	}

	// Windows: the agent service runs as the virtual
	// NT SERVICE account (never SYSTEM), the helper alone
	// as LocalSystem, and both services carry the SCM
	// failure command that runs the retained previous
	// helper's rollback mode.
	services := readPackagingFile(t, "packaging/windows/services.wxs")
	if !strings.Contains(services, `Account="NT SERVICE\Sealrun"`) {
		t.Error("windows agent service is not the NT SERVICE\\Sealrun virtual account")
	}
	if !strings.Contains(services, `Account="LocalSystem"`) {
		t.Error("windows helper service does not declare LocalSystem")
	}
	if got := strings.Count(services, "sealrun-helper.prev.exe&quot; update-rollback"); got != 2 {
		t.Errorf("windows FailureCommand rollback entries = %d, want exactly 2 (agent and helper)", got)
	}

	// The packaged smoke suites assert the no-listener and
	// socket-peer properties on real installs; pin that
	// those assertions stay present in the scripts.
	linuxSmoke := readPackagingFile(t, "packaging/linux/smoke/smoke.sh")
	for _, want := range []string{
		"helper did not stop or socket remains",
		"unrelated user nobody reached the helper socket",
	} {
		if !strings.Contains(linuxSmoke, want) {
			t.Errorf("linux smoke script missing assertion %q", want)
		}
	}
	windowsSmoke := readPackagingFile(t, "packaging/windows/smoke.ps1")
	if !strings.Contains(windowsSmoke, "no listening socket") {
		t.Error("windows smoke script no longer asserts the absence of listening sockets")
	}
}
