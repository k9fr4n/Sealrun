package policy

import (
	"encoding/json"
	"os"
	"testing"
)

func TestContractPolicyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/policy-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name   string `json:"name"`
			Accept bool   `json:"accept"`
			YAML   string `json:"yaml"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		if _, err := Parse([]byte(v.YAML)); (err == nil) != v.Accept {
			t.Errorf("%s: err = %v, want accept %v", v.Name, err, v.Accept)
		}
	}
}
