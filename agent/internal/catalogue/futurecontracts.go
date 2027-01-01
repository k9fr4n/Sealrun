// The pinned registry entries for the six future phase-4B
// business commands (issue #69). These entries are specification
// only in this issue: they are NOT part of ProductionContracts,
// announce no command.* capability, and have no executor until
// their owning issues compile them (service control and reboot
// first, then process termination, then updates installation).
// A catalogue declaring one of these IDs therefore declares an
// unknown command today: syntactically valid and inert, refused
// at execution with command_not_implemented. Owning issues
// consume these entries verbatim; a sibling needing a different
// shape stops and amends the contract instead of inventing one.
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

// FutureContracts returns the six pinned phase-4B registry
// entries exactly as specified, for specification tests and
// vectors. It never feeds ProductionContracts.
func FutureContracts() []Contract {
	return []Contract{
		serviceStartContract(),
		serviceStopContract(),
		systemRebootContract(),
		rebootCancelContract(),
		processTerminateContract(),
		updatesInstallContract(),
	}
}

func serviceNameSchema() (Schema, int, int) {
	minLength, maxLength := 1, ServiceRestartServiceNameMaxLength
	return Schema{
		Type: "object",
		Properties: map[string]Property{
			"service_name": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
		},
		Required: []string{"service_name"},
	}, minLength, maxLength
}

func serviceStartContract() Contract {
	schema, _, _ := serviceNameSchema()
	return Contract{
		ID:                  ServiceStartCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "start_service",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilyServiceControl,
		RateBurst:           1,
		Parameters:          schema,
	}
}

func serviceStopContract() Contract {
	schema, _, _ := serviceNameSchema()
	return Contract{
		ID:                  ServiceStopCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "stop_service",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilyServiceControl,
		RateBurst:           1,
		Parameters:          schema,
	}
}

func systemRebootContract() Contract {
	minimum, maximum := 0.0, 604800.0
	return Contract{
		ID:                  SystemRebootCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "schedule_reboot",
		TimeoutCapSeconds:   30,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilySystemReboot,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"delay_seconds": {Type: "integer", Minimum: &minimum, Maximum: &maximum},
			},
			Required: []string{},
		},
	}
}

func rebootCancelContract() Contract {
	minLength, maxLength := 1, 36
	return Contract{
		ID:                  RebootCancelCommandID,
		SchemaVersion:       1,
		Risk:                RiskOperate,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     RebootCancelHelperOperation,
		TimeoutCapSeconds:   30,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 10,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"operation_id": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
			},
			Required: []string{"operation_id"},
		},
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
