// Contracts of the read-only inventory commands.
package catalogue

import "encoding/json"

// Inventory command IDs.
const (
	SystemResourcesCommandID       = "system.resources"
	StorageVolumesCommandID        = "storage.volumes"
	NetworkInterfacesCommandID     = "network.interfaces"
	ServiceListCommandID           = "service.list"
	ServiceStatusCommandID         = "service.status"
	ProcessListCommandID           = "process.list"
	SoftwareInventoryCommandID     = "software.inventory"
	UpdatesPendingCommandID        = "updates.pending"
	SecurityPostureCommandID       = "security.posture"
	CertificatesInventoryCommandID = "certificates.inventory"
	SessionListCommandID           = "session.list"
	LogsQueryCommandID             = "logs.query"
)

func systemResourcesContract() Contract {
	minimum, maximum := 0.0, 1000.0
	return Contract{
		ID:                  SystemResourcesCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   10,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 10,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"sample_window_ms": {Type: "integer", Minimum: &minimum, Maximum: &maximum},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{"sample_window_ms": json.RawMessage(`250`)},
	}
}

func storageVolumesContract() Contract {
	return Contract{
		ID:                  StorageVolumesCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   10,
		OutputCapBytes:      65536,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"include_mount_paths":       {Type: "boolean"},
				"include_network_volumes":   {Type: "boolean"},
				"include_removable_volumes": {Type: "boolean"},
			},
			Required: []string{},
		},
		GatedFields: []GatedField{{Parameter: "include_mount_paths", OptIn: "allow_mount_paths"}},
		Defaults: map[string]json.RawMessage{
			"include_mount_paths":       json.RawMessage(`false`),
			"include_network_volumes":   json.RawMessage(`false`),
			"include_removable_volumes": json.RawMessage(`false`),
		},
	}
}

func networkInterfacesContract() Contract {
	return Contract{
		ID:                  NetworkInterfacesCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   10,
		OutputCapBytes:      65536,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"include_mac_address":  {Type: "boolean"},
				"include_ip_addresses": {Type: "boolean"},
			},
			Required: []string{},
		},
		// The MAC address is gated by the data sensitivity ceiling
		// alone: requesting it requires max_sensitivity
		// sensitive-data (issue #60); there is no boolean opt-in.
		GatedFields: []GatedField{{Parameter: "include_mac_address", Sensitivity: SensitivitySensitiveData}},
		Defaults: map[string]json.RawMessage{
			"include_mac_address":  json.RawMessage(`false`),
			"include_ip_addresses": json.RawMessage(`true`),
		},
	}
}

func serviceListContract() Contract {
	minimum, maximum := 1.0, 500.0
	maxCursorLength := 512
	return Contract{
		ID:                  ServiceListCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   15,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"state": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"all"`), json.RawMessage(`"running"`),
					json.RawMessage(`"stopped"`), json.RawMessage(`"failed"`),
					json.RawMessage(`"unknown"`),
				}},
				"limit":  {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"cursor": {Type: "string", MaxLength: &maxCursorLength},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{
			"state":  json.RawMessage(`"all"`),
			"limit":  json.RawMessage(`100`),
			"cursor": json.RawMessage(`""`),
		},
	}
}

func processListContract() Contract {
	minimum, maximum := 1.0, 500.0
	maxCursorLength := 512
	return Contract{
		ID:                  ProcessListCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   15,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"limit":  {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"cursor": {Type: "string", MaxLength: &maxCursorLength},
				"sort": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"pid"`), json.RawMessage(`"memory_desc"`),
					json.RawMessage(`"cpu_desc"`),
				}},
				"include_owner":        {Type: "boolean"},
				"include_command_line": {Type: "boolean"},
			},
			Required: []string{},
		},
		GatedFields: []GatedField{
			{Parameter: "include_owner", OptIn: "allow_process_owner"},
			{Parameter: "include_command_line", OptIn: "allow_process_command_line"},
		},
		Defaults: map[string]json.RawMessage{
			"limit":                json.RawMessage(`100`),
			"cursor":               json.RawMessage(`""`),
			"sort":                 json.RawMessage(`"pid"`),
			"include_owner":        json.RawMessage(`false`),
			"include_command_line": json.RawMessage(`false`),
		},
	}
}

func softwareInventoryContract() Contract {
	minimum, maximum := 1.0, 500.0
	maxCursorLength := 512
	return Contract{
		ID:                  SoftwareInventoryCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   60,
		OutputCapBytes:      262144,
		RateIntervalSeconds: 300,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"source": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"all"`), json.RawMessage(`"windows_registry"`),
					json.RawMessage(`"debian"`), json.RawMessage(`"rpm"`),
				}},
				"limit":                 {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"cursor":                {Type: "string", MaxLength: &maxCursorLength},
				"include_install_paths": {Type: "boolean"},
			},
			Required: []string{},
		},
		GatedFields: []GatedField{
			{Parameter: "include_install_paths", OptIn: "allow_install_paths"},
		},
		Defaults: map[string]json.RawMessage{
			"source":                json.RawMessage(`"all"`),
			"limit":                 json.RawMessage(`100`),
			"cursor":                json.RawMessage(`""`),
			"include_install_paths": json.RawMessage(`false`),
		},
	}
}

func updatesPendingContract() Contract {
	minimum, maximum := 1.0, 500.0
	maxCursorLength := 512
	return Contract{
		ID:                  UpdatesPendingCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   60,
		OutputCapBytes:      262144,
		RateIntervalSeconds: 300,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"category": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"all"`), json.RawMessage(`"security"`),
					json.RawMessage(`"critical"`), json.RawMessage(`"other"`),
				}},
				"limit":          {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"cursor":         {Type: "string", MaxLength: &maxCursorLength},
				"include_titles": {Type: "boolean"},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{
			"category":       json.RawMessage(`"all"`),
			"limit":          json.RawMessage(`100`),
			"cursor":         json.RawMessage(`""`),
			"include_titles": json.RawMessage(`true`),
		},
	}
}

func securityPostureContract() Contract {
	return Contract{
		ID:                  SecurityPostureCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   30,
		OutputCapBytes:      65536,
		RateIntervalSeconds: 300,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"include_product_names": {Type: "boolean"},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{
			"include_product_names": json.RawMessage(`true`),
		},
	}
}

func certificatesInventoryContract() Contract {
	minimum, maximum := 1.0, 500.0
	daysMin, daysMax := 0.0, 3650.0
	maxCursorLength := 512
	return Contract{
		ID:                  CertificatesInventoryCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   30,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 300,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"store": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"machine"`), json.RawMessage(`"trust"`),
					json.RawMessage(`"system"`), json.RawMessage(`"all"`),
				}},
				"expiring_within_days": {Type: "integer", Minimum: &daysMin, Maximum: &daysMax},
				"limit":                {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"cursor":               {Type: "string", MaxLength: &maxCursorLength},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{
			"store":  json.RawMessage(`"machine"`),
			"limit":  json.RawMessage(`100`),
			"cursor": json.RawMessage(`""`),
		},
	}
}

func sessionListContract() Contract {
	return Contract{
		ID:                  SessionListCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   10,
		OutputCapBytes:      32768,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"include_identity": {Type: "boolean"},
			},
			Required: []string{},
		},
		GatedFields: []GatedField{
			{Parameter: "include_identity", OptIn: "allow_session_identity"},
		},
		Defaults: map[string]json.RawMessage{
			"include_identity": json.RawMessage(`false`),
		},
	}
}

func logsQueryContract() Contract {
	windowMin, windowMax := 60.0, 86400.0
	limitMin, limitMax := 1.0, 200.0
	maxCursorLength := 512
	return Contract{
		ID:                  LogsQueryCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   30,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 30,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"source": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"system"`), json.RawMessage(`"security"`),
					json.RawMessage(`"application"`), json.RawMessage(`"auth"`),
					json.RawMessage(`"journal"`),
				}},
				"window_seconds": {Type: "integer", Minimum: &windowMin, Maximum: &windowMax},
				"min_level": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"debug"`), json.RawMessage(`"info"`),
					json.RawMessage(`"warning"`), json.RawMessage(`"error"`),
					json.RawMessage(`"critical"`),
				}},
				"limit":           {Type: "integer", Minimum: &limitMin, Maximum: &limitMax},
				"cursor":          {Type: "string", MaxLength: &maxCursorLength},
				"include_message": {Type: "boolean"},
			},
			Required: []string{},
		},
		// Message text needs both local opt-ins: the boolean
		// allow_log_messages and the sensitive-data ceiling
		// (the command itself is already sensitive-data, so
		// the conjunction keeps the opt-in explicit if the
		// command is ever reclassified).
		GatedFields: []GatedField{
			{Parameter: "include_message", OptIn: "allow_log_messages", Sensitivity: SensitivitySensitiveData},
		},
		Defaults: map[string]json.RawMessage{
			"source":          json.RawMessage(`"system"`),
			"window_seconds":  json.RawMessage(`3600`),
			"min_level":       json.RawMessage(`"warning"`),
			"limit":           json.RawMessage(`100`),
			"cursor":          json.RawMessage(`""`),
			"include_message": json.RawMessage(`false`),
		},
	}
}

func serviceStatusContract() Contract {
	minLength, maxLength := 1, ServiceRestartServiceNameMaxLength
	return Contract{
		ID:                  ServiceStatusCommandID,
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   10,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 10,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"service_name": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
			},
			Required: []string{"service_name"},
		},
	}
}
