package transport

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
)

var capabilityBase = []string{"heartbeat.v1", "renewal.v1", "trust-rotation.v1", "revocation.v1", "signed-update.v1"}

var capabilityRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,95}$`)

func TestContractCapabilityVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/capability-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name         string              `json:"name"`
			GOOS         string              `json:"goos"`
			GOARCH       string              `json:"goarch"`
			Registry     map[string][]string `json:"registry"`
			Capabilities []string            `json:"capabilities"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		var entries []catalogue.Contract
		for id, platforms := range v.Registry {
			entry, ok := catalogue.ProductionContracts().Lookup(id)
			if !ok {
				t.Fatalf("%s: unknown command %q", v.Name, id)
			}
			entry.Platforms = platforms
			entries = append(entries, entry)
		}
		contracts, err := catalogue.NewContracts(entries...)
		if err != nil {
			t.Fatal(err)
		}
		if got := commandCapabilities(capabilityBase, v.GOOS, v.GOARCH, contracts); !slices.Equal(got, v.Capabilities) {
			t.Errorf("%s: %v", v.Name, got)
		}
	}
}

func FuzzCommandCapabilities(f *testing.F) {
	f.Add("linux", "amd64")
	f.Add("windows", "arm64")
	f.Add("darwin", "386")
	f.Fuzz(func(t *testing.T, goos, goarch string) {
		got := commandCapabilities(capabilityBase, goos, goarch, catalogue.ProductionContracts())
		if len(got) > 128 || !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
			t.Fatalf("capabilities out of bounds: %v", got)
		}
		for _, c := range got {
			if !capabilityRe.MatchString(c) {
				t.Fatalf("capability %q", c)
			}
		}
	})
}

// Production capabilities stay within the bounds of older servers, and
// the largest admissible list fits the heartbeat size cap.
func TestCapabilityBounds(t *testing.T) {
	got := commandCapabilities(append([]string{"operator-authorisation.v1"}, capabilityBase...), "windows", "amd64", catalogue.ProductionContracts())
	if len(got) > 32 {
		t.Errorf("%d capabilities exceed the previous maximum of 32", len(got))
	}
	for _, c := range got {
		if len(c) > 64 {
			t.Errorf("capability %q exceeds the previous maximum of 64", c)
		}
	}
	largest := make([]string, 128)
	for i := range largest {
		largest[i] = fmt.Sprintf("c%095d", i)
	}
	raw, err := json.Marshal(largest)
	if err != nil || len(raw) > 15*1024 {
		t.Errorf("largest list = %d bytes", len(raw))
	}
}
