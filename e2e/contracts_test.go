package e2e

import (
	"bytes"
	"os"
	"testing"
)

// The test-only command of the pipeline suites must not reach the
// shipped binary.
func TestProductionBinaryHasNoTestCommand(t *testing.T) {
	binary, err := os.ReadFile(binaryUnderTest)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"test.operate", "test.write", "test.sensitive"} {
		if bytes.Contains(binary, []byte(id)) {
			t.Errorf("binary contains %q", id)
		}
	}
}
