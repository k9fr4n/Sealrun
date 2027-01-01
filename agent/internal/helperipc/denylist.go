// The compiled-in critical-service denylist (issue #70): a
// service on this list must never be started or stopped
// through Sealrun, even when both local allowlists and a
// fresh operator authorisation name it. The list lives in
// this shared leaf package so the agent pipeline and the
// privileged helper enforce byte-identical rules; it cannot
// be edited by catalogue, policy, job or helper allowlist
// file. It deliberately does not apply to service.restart
// (documented asymmetry pending a separate decision).
package helperipc

import (
	"runtime"
	"strings"
)

// ServiceDenied reports whether name is on the critical-service
// denylist for the running platform. Other platforms fail
// closed with the union of both platform lists.
func ServiceDenied(name string) bool {
	return deniedFor(runtime.GOOS, name)
}

// deniedFor is the GOOS-parameterised core, kept pure so the
// tests can exercise both platform lists on any host.
func deniedFor(goos, name string) bool {
	switch goos {
	case "linux":
		return deniedLinux(name)
	case "windows":
		return deniedWindows(name)
	default:
		return deniedLinux(name) || deniedWindows(name)
	}
}

func deniedLinux(name string) bool {
	switch name {
	case "sealrun", "sealrun-helper", "sealrun-update-rollback", "dbus":
		return true
	}
	return strings.HasPrefix(name, "systemd-")
}

var deniedWindowsNames = map[string]bool{
	"sealrun": true, "sealrunhelper": true,
	"rpcss": true, "rpceptmapper": true, "dcomlaunch": true,
	"lsm": true, "plugplay": true, "power": true, "profsvc": true,
	"samss": true, "sens": true, "gpsvc": true, "usermanager": true,
	"eventlog": true, "dhcp": true, "dnscache": true,
	"lanmanserver": true, "lanmanworkstation": true, "netlogon": true,
	"ntds": true, "kdc": true, "trustedinstaller": true,
	"wuauserv": true, "windefend": true, "mpssvc": true,
	"bfe": true, "cryptsvc": true,
}

func deniedWindows(name string) bool {
	// Case-insensitive comparison for the denylist only; the
	// allowlists stay exact byte equality. w32time is
	// deliberately absent (documented clock risk).
	return deniedWindowsNames[strings.ToLower(name)]
}
