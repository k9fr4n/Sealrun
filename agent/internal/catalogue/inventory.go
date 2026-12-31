// Contracts of the read-only inventory commands.
package catalogue

import "encoding/json"

// Inventory command IDs.
const (
	SystemResourcesCommandID   = "system.resources"
	StorageVolumesCommandID    = "storage.volumes"
	NetworkInterfacesCommandID = "network.interfaces"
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
