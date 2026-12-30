package packaging_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/helper"
	"github.com/k9fr4n/sealrun/agent/internal/operatorauth"
	"github.com/k9fr4n/sealrun/agent/internal/policy"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// agent/internal/packaging/packaging_test.go -> repo root.
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	clean, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return clean
}

func pkgPath(t *testing.T, elems ...string) string {
	t.Helper()
	parts := append([]string{repoRoot(t), "packaging", "linux"}, elems...)
	return filepath.Join(parts...)
}

func readLines(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		lines[strings.TrimRight(line, "\r")] = true
	}
	return lines
}

// The shipped examples must validate with the real loaders,
// so an administrator copying one gets a working starting
// point and CI catches schema drift in either direction.
func TestPackagingExamplesValidate(t *testing.T) {
	if _, err := config.Load(pkgPath(t, "examples", "config.yaml.example")); err != nil {
		t.Fatalf("config.yaml.example does not validate: %v", err)
	}
	pol, err := policy.Load(pkgPath(t, "examples", "policy.yaml.example"))
	if err != nil {
		t.Fatalf("policy.yaml.example does not validate: %v", err)
	}
	if pol.Mode() != policy.ModeReadOnly {
		t.Fatalf("policy example mode = %q, want read-only starting point", pol.Mode())
	}
	allow, err := helper.LoadAllowlist(pkgPath(t, "examples", "helper", "allowlist.json.example"))
	if err != nil {
		t.Fatalf("allowlist.json.example does not validate: %v", err)
	}
	if len(allow.Services) != 0 {
		t.Fatal("allowlist example must start refusing every service (empty allowed_services)")
	}
	agentAnchors, err := operatorauth.LoadAnchors(pkgPath(t, "examples", "operator-trust.json.example"))
	if err != nil {
		t.Fatalf("agent operator-trust example does not load: %v", err)
	}
	if agentAnchors.Invalid() || agentAnchors.NonRevokedCount() < 1 {
		t.Fatal("agent operator-trust example must load with a non-revoked anchor")
	}
	helperAnchors, err := operatorauth.LoadAnchors(pkgPath(t, "examples", "helper", "operator-trust.json.example"))
	if err != nil {
		t.Fatalf("helper operator-trust example does not load: %v", err)
	}
	if helperAnchors.Invalid() || helperAnchors.NonRevokedCount() < 1 {
		t.Fatal("helper operator-trust example must load with a non-revoked anchor")
	}
	agentBytes, err := os.ReadFile(pkgPath(t, "examples", "operator-trust.json.example"))
	if err != nil {
		t.Fatal(err)
	}
	helperBytes, err := os.ReadFile(pkgPath(t, "examples", "helper", "operator-trust.json.example"))
	if err != nil {
		t.Fatal(err)
	}
	if string(agentBytes) != string(helperBytes) {
		t.Fatal("the two operator-trust examples must be byte-identical copies")
	}
	// Issue #44 amendment A: the update example loads through
	// the same record format with role exactly "update".
	updateAnchors, err := operatorauth.LoadAnchorsForRole(pkgPath(t, "examples", "update-trust.json.example"), operatorauth.RoleUpdate)
	if err != nil {
		t.Fatalf("update-trust example does not load: %v", err)
	}
	if updateAnchors.Invalid() || updateAnchors.NonRevokedCount() < 1 {
		t.Fatal("update-trust example must load with a non-revoked anchor")
	}
}

func TestPolkitRuleExact(t *testing.T) {
	data, err := os.ReadFile(pkgPath(t, "polkit", "50-sealrun-helper.rules"))
	if err != nil {
		t.Fatal(err)
	}
	want := "// /usr/share/polkit-1/rules.d/50-sealrun-helper.rules\n" +
		"polkit.addRule(function(action, subject) {\n" +
		"    if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n" +
		"        subject.user == \"sealrun-helper\" &&\n" +
		"        action.lookup(\"verb\") == \"restart\") {\n" +
		"        return polkit.Result.YES;\n" +
		"    }\n" +
		"});\n"
	if string(data) != want {
		t.Fatalf("polkit rule differs from the pinned grant:\n got: %q\nwant: %q", string(data), want)
	}
}

func TestUnitsPinned(t *testing.T) {
	agent := readLines(t, pkgPath(t, "systemd", "sealrun.service"))
	helperUnit := readLines(t, pkgPath(t, "systemd", "sealrun-helper.service"))

	common := []string{
		"NoNewPrivileges=true",
		"CapabilityBoundingSet=",
		"AmbientCapabilities=",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"ProtectKernelTunables=true",
		"ProtectKernelModules=true",
		"ProtectKernelLogs=true",
		"ProtectControlGroups=true",
		"ProtectClock=true",
		"ProtectHostname=true",
		"ProtectProc=invisible",
		"ProcSubset=pid",
		"RemoveIPC=true",
		"LockPersonality=true",
		"MemoryDenyWriteExecute=true",
		"RestrictRealtime=true",
		"RestrictSUIDSGID=true",
		"RestrictNamespaces=true",
		"KeyringMode=private",
		"SystemCallArchitectures=native",
		"SystemCallFilter=@system-service",
		"SystemCallErrorNumber=EPERM",
		"UMask=0077",
	}
	for _, line := range common {
		if !agent[line] {
			t.Errorf("agent unit missing hardening line: %s", line)
		}
		if !helperUnit[line] {
			t.Errorf("helper unit missing hardening line: %s", line)
		}
	}

	agentWant := []string{
		"ExecStart=/usr/bin/sealrun serve --config /etc/sealrun/config.yaml",
		"User=sealrun",
		"Group=sealrun",
		"RestartPreventExitStatus=3",
		"RestartSec=10s",
		"Requires=sealrun-helper.service",
		"After=network-online.target sealrun-helper.service",
		"PrivateUsers=true",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"ReadWritePaths=/var/lib/sealrun",
		"ReadOnlyPaths=/etc/sealrun",
		"StateDirectoryMode=0700",
	}
	for _, line := range agentWant {
		if !agent[line] {
			t.Errorf("agent unit missing pinned line: %s", line)
		}
	}

	helperWant := []string{
		// Bare binary, no arguments (amendment C).
		"ExecStart=/usr/bin/sealrun-helper",
		"User=sealrun-helper",
		"Group=sealrun-helper",
		"SupplementaryGroups=sealrun",
		"RestartSec=5s",
		"RuntimeDirectory=sealrun-helper",
		"RuntimeDirectoryMode=0710",
		"StateDirectoryMode=0700",
		"PrivateNetwork=true",
		"IPAddressDeny=any",
		"RestrictAddressFamilies=AF_UNIX",
		"ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper",
		"ReadOnlyPaths=/etc/sealrun-helper",
	}
	for _, line := range helperWant {
		if !helperUnit[line] {
			t.Errorf("helper unit missing pinned line: %s", line)
		}
	}
	for line := range helperUnit {
		if strings.HasPrefix(line, "PrivateUsers=") {
			t.Errorf("helper unit must not set PrivateUsers (found %q)", line)
		}
		if strings.HasPrefix(line, "/var/log") || strings.Contains(line, "/var/log/sealrun") {
			t.Errorf("helper unit references a /var/log layout: %q", line)
		}
	}
	for line := range agent {
		if strings.Contains(line, "/var/log/sealrun") {
			t.Errorf("agent unit references a /var/log layout: %q", line)
		}
	}
}

func TestSysusersAndTmpfilesPinned(t *testing.T) {
	data, err := os.ReadFile(pkgPath(t, "sysusers.d", "sealrun.conf"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		got = append(got, line)
	}
	want := []string{
		"u sealrun - \"Sealrun agent\" /var/lib/sealrun /usr/sbin/nologin",
		"u sealrun-helper - \"Sealrun helper\" /var/lib/sealrun-helper /usr/sbin/nologin",
		"g sealrun -",
		"m sealrun-helper sealrun",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sysusers fragment differs:\n got: %q\nwant: %q", got, want)
	}

	tmp := readLines(t, pkgPath(t, "tmpfiles.d", "sealrun.conf"))
	for _, line := range []string{
		"d /etc/sealrun 0750 root sealrun -",
		"d /etc/sealrun/trust 0750 root sealrun -",
		"d /etc/sealrun-helper 0750 root sealrun-helper -",
		"d /var/lib/sealrun 0700 sealrun sealrun -",
		"d /var/lib/sealrun-helper 0700 sealrun-helper sealrun-helper -",
		"d /run/sealrun-helper 0710 sealrun-helper sealrun -",
	} {
		if !tmp[line] {
			t.Errorf("tmpfiles fragment missing pinned line: %s", line)
		}
	}
}
