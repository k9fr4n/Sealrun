package packaging_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helper"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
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
	// Amendment B/D: the helper carries its own update anchor
	// copy, loaded through the same role "update" record.
	helperUpdateAnchors, err := operatorauth.LoadAnchorsForRole(pkgPath(t, "examples", "helper", "update-trust.json.example"), operatorauth.RoleUpdate)
	if err != nil {
		t.Fatalf("helper update-trust example does not load: %v", err)
	}
	if helperUpdateAnchors.Invalid() || helperUpdateAnchors.NonRevokedCount() < 1 {
		t.Fatal("helper update-trust example must load with a non-revoked anchor")
	}
	helperUpdateBytes, err := os.ReadFile(pkgPath(t, "examples", "helper", "update-trust.json.example"))
	if err != nil {
		t.Fatal(err)
	}
	agentUpdateBytes, err := os.ReadFile(pkgPath(t, "examples", "update-trust.json.example"))
	if err != nil {
		t.Fatal(err)
	}
	if string(agentUpdateBytes) != string(helperUpdateBytes) {
		t.Fatal("the two update-trust examples must be byte-identical copies")
	}
	// The helper update revocation mirror example must parse
	// as the mirror shape (envelope content is a placeholder
	// and is not verified here).
	mirrorBytes, err := os.ReadFile(pkgPath(t, "examples", "helper", "revocations-update.json.example"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := updateverify.ParseMirror(mirrorBytes); err != nil {
		t.Fatalf("helper revocations-update example does not parse as a mirror: %v", err)
	}
}

func TestPolkitRuleExact(t *testing.T) {
	data, err := os.ReadFile(pkgPath(t, "polkit", "50-sealrun-helper.rules"))
	if err != nil {
		t.Fatal(err)
	}
	want := "// /usr/share/polkit-1/rules.d/50-sealrun-helper.rules\n" +
		"polkit.addRule(function(action, subject) {\n" +
		"    if (subject.user != \"sealrun-helper\") {\n" +
		"        return;\n" +
		"    }\n" +
		"    if (action.id == \"org.freedesktop.systemd1.manage-units\") {\n" +
		"        var verb = action.lookup(\"verb\");\n" +
		"        if (verb == \"start\" || verb == \"stop\" || verb == \"restart\") {\n" +
		"            return polkit.Result.YES;\n" +
		"        }\n" +
		"    }\n" +
		"    if (action.id == \"org.freedesktop.login1.reboot\") {\n" +
		"        return polkit.Result.YES;\n" +
		"    }\n" +
		"    if (action.id == \"org.freedesktop.packagekit.update-packages\") {\n" +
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
	rollbackUnit := readLines(t, pkgPath(t, "systemd", "sealrun-update-rollback.service"))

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
		// The rollback unit copies the helper hardening block.
		if !rollbackUnit[line] {
			t.Errorf("rollback unit missing hardening line: %s", line)
		}
	}

	agentWant := []string{
		"ExecStart=/usr/lib/sealrun/current/sealrun serve --config /etc/sealrun/config.yaml",
		"User=sealrun",
		"Group=sealrun",
		"RestartPreventExitStatus=3",
		"RestartSec=10s",
		"Requires=sealrun-helper.service",
		"After=network-online.target sealrun-helper.service",
		"StartLimitIntervalSec=300",
		"StartLimitBurst=3",
		"OnFailure=sealrun-update-rollback.service",
		"PrivateUsers=true",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"ReadWritePaths=/var/lib/sealrun /var/lib/sealrun-update",
		"ReadOnlyPaths=/etc/sealrun",
		"StateDirectoryMode=0700",
	}
	for _, line := range agentWant {
		if !agent[line] {
			t.Errorf("agent unit missing pinned line: %s", line)
		}
	}

	helperWant := []string{
		// Bare binary, no arguments (amendment C), through
		// the current build symlink (amendment B).
		"ExecStart=/usr/lib/sealrun/current/sealrun-helper",
		"User=sealrun-helper",
		"Group=sealrun-helper",
		"SupplementaryGroups=sealrun",
		"RestartSec=5s",
		"StartLimitIntervalSec=300",
		"StartLimitBurst=3",
		"OnFailure=sealrun-update-rollback.service",
		"RuntimeDirectory=sealrun-helper",
		"RuntimeDirectoryMode=0710",
		"StateDirectoryMode=0700",
		"PrivateNetwork=true",
		"IPAddressDeny=any",
		"RestrictAddressFamilies=AF_UNIX",
		"ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update",
		"ReadOnlyPaths=/etc/sealrun-helper",
	}
	for _, line := range helperWant {
		if !helperUnit[line] {
			t.Errorf("helper unit missing pinned line: %s", line)
		}
	}

	// The rollback unit (amendments B/D): a oneshot running
	// the prev helper binary's update-rollback subcommand,
	// gated on the prev helper existing, hardened like the
	// helper unit.
	rollbackWant := []string{
		"Type=oneshot",
		"User=sealrun-helper",
		"Group=sealrun-helper",
		"SupplementaryGroups=sealrun",
		"ConditionPathExists=/usr/lib/sealrun/prev/sealrun-helper",
		"ExecStart=/usr/lib/sealrun/prev/sealrun-helper update-rollback",
		"TimeoutStartSec=3900",
		"PrivateNetwork=true",
		"IPAddressDeny=any",
		"RestrictAddressFamilies=AF_UNIX",
		"ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update",
		"ReadOnlyPaths=/etc/sealrun-helper",
	}
	for _, line := range rollbackWant {
		if !rollbackUnit[line] {
			t.Errorf("rollback unit missing pinned line: %s", line)
		}
	}
	for line := range rollbackUnit {
		if strings.HasPrefix(line, "PrivateUsers=") {
			t.Errorf("rollback unit must not set PrivateUsers (found %q)", line)
		}
		if strings.HasPrefix(line, "RestartPreventExitStatus=") {
			t.Errorf("rollback unit must not set RestartPreventExitStatus (found %q)", line)
		}
		if strings.Contains(line, "/var/log/sealrun") {
			t.Errorf("rollback unit references a /var/log layout: %q", line)
		}
	}
	// The pre-amendment /usr/bin ExecStart paths are gone.
	if agent["ExecStart=/usr/bin/sealrun serve --config /etc/sealrun/config.yaml"] {
		t.Error("agent unit still uses the pre-amendment /usr/bin ExecStart path")
	}
	if helperUnit["ExecStart=/usr/bin/sealrun-helper"] {
		t.Error("helper unit still uses the pre-amendment /usr/bin ExecStart path")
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
		"d /usr/lib/sealrun 0750 sealrun-helper sealrun -",
		"d /var/lib/sealrun-update 0770 sealrun sealrun-helper -",
	} {
		if !tmp[line] {
			t.Errorf("tmpfiles fragment missing pinned line: %s", line)
		}
	}
}
