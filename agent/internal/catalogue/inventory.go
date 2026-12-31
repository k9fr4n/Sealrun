// Contracts of the read-only inventory commands.
package catalogue

import "encoding/json"

// Inventory command IDs.
const (
	SystemResourcesCommandID = "system.resources"
	StorageVolumesCommandID  = "storage.volumes"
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
