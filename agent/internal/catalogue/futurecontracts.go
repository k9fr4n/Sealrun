// The pinned registry entry for updates.install (issue
// 4B.4, issue #72) moved to the production registry in
// contracts.go with its owning issue, exactly as the
// service.start, service.stop, system.reboot,
// system.reboot_cancel entries moved with issue #70 and
// the process.terminate entry moved with issue #71. No
// future phase-4B business command remains: this file
// pins only the command IDs for specification tests and
// vectors.
package catalogue

// Future command IDs pinned for phase 4B.
const (
	ServiceStartCommandID     = "service.start"
	ServiceStopCommandID      = "service.stop"
	SystemRebootCommandID     = "system.reboot"
	ProcessTerminateCommandID = "process.terminate"
	UpdatesInstallCommandID   = "updates.install"
)

// FutureContracts returns no entries: every pinned
// phase-4B business command is in the production
// registry. It never feeds ProductionContracts.
func FutureContracts() []Contract {
	return nil
}
