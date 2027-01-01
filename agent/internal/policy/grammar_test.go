package policy

import (
	"encoding/json"
	"os"
	"testing"
)

// TestCommandIDGrammarWidened executes the grammar rows of
// spec/contracts/operations-vectors.json against this
// package's command-ID validator (amendment I): segments are
// [a-z][a-z0-9_]*, so system.reboot_cancel is valid while
// dot-less system_info stays invalid.
func TestCommandIDGrammarWidened(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/operations-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Grammar struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"grammar"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("vectors: %v", err)
	}
	for _, id := range file.Grammar.Valid {
		if !isCommandIDPattern(id) {
			t.Errorf("valid id %q refused", id)
		}
	}
	for _, id := range file.Grammar.Invalid {
		if isCommandIDPattern(id) {
			t.Errorf("invalid id %q accepted", id)
		}
	}
}
