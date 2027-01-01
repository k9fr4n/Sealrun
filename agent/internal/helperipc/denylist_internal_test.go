package helperipc

import "testing"

// TestServiceDeniedTable exercises both platform lists
// through the GOOS-parameterised core on any host.
func TestServiceDeniedTable(t *testing.T) {
	linuxDenied := []string{
		"sealrun", "sealrun-helper", "sealrun-update-rollback", "dbus",
		"systemd-logind", "systemd-journald", "systemd-udevd",
		"systemd-networkd", "systemd-resolved", "systemd-", "systemd-future-thing",
	}
	for _, name := range linuxDenied {
		if !deniedFor("linux", name) {
			t.Errorf("linux: %q must be denied", name)
		}
	}
	for _, name := range []string{"sshd", "Spooler", "w32time", "systemd", "sealrun2", "dbus2", "my-dbus", ""} {
		if deniedFor("linux", name) {
			t.Errorf("linux: %q must not be denied", name)
		}
	}
	windowsDenied := []string{
		"Sealrun", "SealrunHelper", "sealrun", "SEALRUNHELPER", "sEaLrUn",
		"RpcSs", "RPCSS", "RpcEptMapper", "DcomLaunch", "LSM", "PlugPlay",
		"Power", "ProfSvc", "SamSs", "SENS", "gpsvc", "UserManager",
		"EventLog", "Dhcp", "Dnscache", "DNSCACHE", "LanmanServer",
		"LanmanWorkstation", "Netlogon", "NTDS", "Kdc", "TrustedInstaller",
		"trustedinstaller", "wuauserv", "WinDefend", "windefend", "mpssvc",
		"BFE", "CryptSvc",
	}
	for _, name := range windowsDenied {
		if !deniedFor("windows", name) {
			t.Errorf("windows: %q must be denied", name)
		}
	}
	for _, name := range []string{"w32time", "W32Time", "sshd", "Spooler", "SealrunHelper2", "RpcSs2", ""} {
		if deniedFor("windows", name) {
			t.Errorf("windows: %q must not be denied", name)
		}
	}
	// Other platforms fail closed with the union.
	for _, name := range append(linuxDenied, windowsDenied...) {
		if !deniedFor("darwin", name) {
			t.Errorf("other GOOS: %q must be denied (union)", name)
		}
	}
	if deniedFor("darwin", "sshd") || deniedFor("darwin", "w32time") {
		t.Error("other GOOS: ordinary names must not be denied")
	}
}
