package packaging_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func winPath(t *testing.T, elems ...string) string {
	t.Helper()
	parts := append([]string{repoRoot(t), "packaging", "windows"}, elems...)
	return filepath.Join(parts...)
}

func readWindowsSource(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(winPath(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestWindowsUpgradeCodePinned: the committed UpgradeCode
// is the single identity every Sealrun MSI shares across
// versions; changing it would break major upgrades, so
// it is pinned here like the Linux unit hardening.
func TestWindowsUpgradeCodePinned(t *testing.T) {
	all := ""
	for _, name := range []string{"sealrun.wxs", "services.wxs", "acls.wxs", "eventlog.wxs"} {
		all += readWindowsSource(t, name)
	}
	const upgradeCode = "{A8B3DF44-CC7B-4B74-92B5-410946E7E1F2}"
	if !strings.Contains(all, `UpgradeCode="`+upgradeCode+`"`) {
		t.Fatalf("UpgradeCode %s not found in packaging/windows sources", upgradeCode)
	}
	if strings.Count(all, upgradeCode) != 1 {
		t.Fatalf("UpgradeCode occurs %d times, want exactly 1", strings.Count(all, upgradeCode))
	}
	// No custom actions anywhere in the packaging sources.
	for _, name := range []string{"sealrun.wxs", "services.wxs", "acls.wxs", "eventlog.wxs", "build-msi.ps1", "smoke.ps1"} {
		body := readWindowsSource(t, name)
		if strings.Contains(body, "<CustomAction") || strings.Contains(body, "CustomActionRef") {
			t.Errorf("%s contains a custom action (issue #43 forbids them)", name)
		}
	}
}

// TestWindowsPinnedServiceAndAclConstants: the pinned SID,
// service names, failure delays and privilege names the
// smoke test asserts must be present in the WiX sources,
// so installer and assertions cannot drift apart silently.
func TestWindowsPinnedServiceAndAclConstants(t *testing.T) {
	services := readWindowsSource(t, "services.wxs")
	acls := readWindowsSource(t, "acls.wxs")
	for _, want := range []string{
		`Name="Sealrun"`,
		`Name="SealrunHelper"`,
		`Account="NT SERVICE\Sealrun"`,
		`Account="LocalSystem"`,
		`ServiceSid="unrestricted"`,
		// Native registry encoding (amendment H' fallback
		// after the native tables proved broken): delayed
		// autostart, flag off, and the FailureActions
		// binary (amendment D: reset 86400 = 80510100 LE,
		// reboot field 0, command field 1 as the sentinel
		// for the separate FailureCommand value, 3 actions
		// at offset 20 -- restart delays 5000/15000 ms in
		// LE, then run-command type 3 with delay 0) plus
		// the FailureCommand rollback command naming the
		// retained previous helper binary.
		`Name="DelayedAutostart"`,
		`Name="FailureActionsOnNonCrashFailures" Type="integer" Value="0"`,
		`Name="RequiredPrivileges"`,
		`Name="FailureActions"`,
		`8051010000000000010000000300000014000000010000008813000001000000983A00000300000000000000`,
		`Name="FailureCommand" Type="string" Value="&quot;[ProgramFiles64Folder]Sealrun\sealrun-helper.prev.exe&quot; update-rollback"`,
		// RequiredPrivileges multi-sz hex prefixes
		// (UTF-16LE "SeChangeNotify…" / "SeImpersonate…" /
		// "SeShutdown…" — the last added by issue #70 for
		// reboot initiation).
		`530065004300680061006E0067006500`,
		`5300650049006D0070006500720073006F006E00610074006500`,
		`53006500530068007500740064006F0077006E00`,
	} {
		if !strings.Contains(services, want) {
			t.Errorf("services.wxs missing pinned %s", want)
		}
	}
	const agentSID = "S-1-5-80-787705517-2111034572-353041054-934407914-43127423"
	// The ACL table grants the agent SID literally; the
	// service installs reference the account by name
	// (NT SERVICE\Sealrun resolves to this SID, asserted
	// in TestWindowsUpgradeCodePinned's sibling checks and
	// by the smoke SID resolution).
	if !strings.Contains(acls, agentSID) {
		t.Error("pinned agent SID missing from ACL sources")
	}
	// Signed-update handoff directory (amendment B): the
	// installer owns %ProgramData%\Sealrun\update-handoff
	// with the state-directory DACL shape (agent Modify
	// 0x001301BF); the smoke test asserts the same pin.
	if !strings.Contains(acls, `Id="PDUpdateHandoff"`) || !strings.Contains(acls, `Directory="PDUpdateHandoff"`) {
		t.Error("update-handoff directory component missing from ACL sources")
	}
	smoke := readWindowsSource(t, "smoke.ps1")
	for _, want := range []string{
		"update-handoff",
		"sealrun-helper.prev.exe",
		"FailureCommand",
	} {
		if !strings.Contains(smoke, want) {
			t.Errorf("smoke.ps1 missing pinned %s", want)
		}
	}
	// The helper binary must carry no arguments (C'): the
	// helper ServiceInstall has no Arguments attribute.
	if strings.Contains(services, `Id="SvcSealrunHelper"`) && strings.Contains(services, "SvcSealrunHelper") {
		// The agent install is the only one with Arguments.
		if strings.Count(services, "Arguments=") != 1 {
			t.Errorf("services.wxs Arguments count = %d, want exactly 1 (agent only); helper must be bare",
				strings.Count(services, "Arguments="))
		}
	}
}

// TestWindowsSeedAndExampleStaging: the seeded helper
// state bytes are exact (B'), and the build script stages
// examples from the single Linux source so both platforms
// ship byte-identical examples.
func TestWindowsSeedAndExampleStaging(t *testing.T) {
	seed, err := os.ReadFile(winPath(t, "seed", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"version\":1,\"replay_records\":[],\"idempotency_records\":[]}\n"
	if string(seed) != want {
		t.Fatalf("seed state.json = %q, want exact %q", seed, want)
	}
	acls := readWindowsSource(t, "acls.wxs")
	if !strings.Contains(acls, `Permanent="yes"`) || !strings.Contains(acls, `NeverOverwrite="yes"`) {
		t.Error("seed component must be Permanent + NeverOverwrite (amendment B')")
	}
	build := readWindowsSource(t, "build-msi.ps1")
	if !strings.Contains(build, `..\linux\examples`) {
		t.Error("build-msi.ps1 must stage examples from packaging/linux/examples (single source)")
	}
	// The helper example staging list must carry the
	// signed-update helper examples beside the existing
	// ones, and acls.wxs must ship them with the
	// helper-only DACL.
	if !strings.Contains(build, `'allowlist.json.example', 'operator-trust.json.example', 'revocations-emergency.json.example', 'update-trust.json.example', 'revocations-update.json.example'`) {
		t.Error("build-msi.ps1 helper examples list must include update-trust.json.example and revocations-update.json.example")
	}
	for _, want := range []string{"CmpHelperUpdateTrustExample", "CmpHelperRevocationsUpdateExample"} {
		if !strings.Contains(acls, `Id="`+want+`"`) {
			t.Errorf("acls.wxs missing helper example component %s", want)
		}
	}
	if !strings.Contains(build, "sealrun-$Version-windows-$Arch-unsigned.msi") {
		t.Error("build-msi.ps1 artefact name must carry the unsigned label (amendment G')")
	}
	sealrun := readWindowsSource(t, "sealrun.wxs")
	if !strings.Contains(sealrun, "UNSIGNED") {
		t.Error("sealrun.wxs must label the build unsigned (amendment G')")
	}
}
