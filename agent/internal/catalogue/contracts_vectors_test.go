package catalogue

import (
	"encoding/json"
	"os"
	"testing"
)

func TestContractCatalogueVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/catalogue-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name    string          `json:"name"`
			Accept  bool            `json:"accept"`
			Payload json.RawMessage `json:"payload"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		if _, err := decodePayload(v.Payload, "test"); (err == nil) != v.Accept {
			t.Errorf("%s: err = %v, want accept %v", v.Name, err, v.Accept)
		}
	}
}

func FuzzCataloguePayloadDecode(f *testing.F) {
	f.Add([]byte(pinnedPayloadV2))
	f.Add([]byte(`{"format_version":2,"version":8,"issued_at":"2026-12-30T09:00:00Z","commands":[{"id":"system.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cat, err := decodePayload(data, "test")
		if err != nil {
			return
		}
		for _, cmd := range cat.Commands {
			if !ProductionContracts().Consistent(cmd) {
				t.Fatalf("accepted a widening declaration of %q", cmd.ID)
			}
		}
	})
}
