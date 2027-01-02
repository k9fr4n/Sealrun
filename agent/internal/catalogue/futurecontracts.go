// The pinned registry entries for the remaining future
// phase-4B business commands (process.terminate and
// updates.install, issues 4B.3/4B.4). These entries are
// specification only: they are NOT part of
// ProductionContracts, announce no command.* capability, and
// have no executor until their owning issues compile them.
// A catalogue declaring one of these IDs therefore declares
// an unknown command today: syntactically valid and inert,
// refused at execution with command_not_implemented. Owning
// issues consume these entries verbatim; a sibling needing a
// different shape stops and amends the contract instead of
// inventing one. The service.start, service.stop,
// system.reboot and system.reboot_cancel entries moved to
// the production registry in contracts.go with issue #70.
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

// FutureContracts returns the two remaining pinned phase-4B
// registry entries exactly as specified, for specification
// tests and vectors. It never feeds ProductionContracts.
func FutureContracts() []Contract {
	return []Contract{
		processTerminateContract(),
		updatesInstallContract(),
	}
}

func processTerminateContract() Contract {
	minimum, maximum := 1.0, 4194304.0
	return Contract{
		ID:                  ProcessTerminateCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "terminate_process",
		TimeoutCapSeconds:   60,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 30,
		OperationFamily:     OperationFamilyProcessTerminate,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"pid":   {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"force": {Type: "boolean"},
			},
			Required: []string{"pid"},
		},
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
