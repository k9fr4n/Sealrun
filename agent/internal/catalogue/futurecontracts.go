// The pinned registry entry for the remaining future
// phase-4B business command (updates.install, issue 4B.4).
// This entry is specification only: it is NOT part of
// ProductionContracts, announces no command.* capability, and
// has no executor until its owning issue compiles it.
// A catalogue declaring this ID therefore declares
// an unknown command today: syntactically valid and inert,
// refused at execution with command_not_implemented. The
// owning issue consumes this entry verbatim; a sibling
// needing a different shape stops and amends the contract
// instead of inventing one. The service.start, service.stop,
// system.reboot and system.reboot_cancel entries moved to
// the production registry in contracts.go with issue #70,
// and the process.terminate entry moved there with
// issue #71.
//
// Timeout is the admission timeout (verification, reservation,
// operation creation, helper registration, admission result),
// never the operation duration. Output caps bound the
// serialised admission data.
package catalogue

// Future command IDs pinned for phase 4B.
const (
	ServiceStartCommandID     = "service.start"
	ServiceStopCommandID      = "service.stop"
	SystemRebootCommandID     = "system.reboot"
	ProcessTerminateCommandID = "process.terminate"
	UpdatesInstallCommandID   = "updates.install"
)

// FutureContracts returns the one remaining pinned phase-4B
// registry entry exactly as specified, for specification
// tests and vectors. It never feeds ProductionContracts.
func FutureContracts() []Contract {
	return []Contract{
		updatesInstallContract(),
	}
}

func updatesInstallContract() Contract {
	return Contract{
		ID:                  UpdatesInstallCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "install_updates",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 3600,
		OperationFamily:     OperationFamilyUpdatesInstall,
		RateBurst:           1,
		Parameters:          Schema{Type: "object", Properties: map[string]Property{}, Required: []string{}},
	}
}
