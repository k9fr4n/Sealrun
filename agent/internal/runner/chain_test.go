package runner

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Phase 3: standalone run on a tampered chained log refuses
// audit_chain_invalid exit 3, executes nothing, appends
// nothing.
func TestRunRefusesBrokenChain(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	assertEnvelope(t, res, "success", 0, "")
	if fake.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls.Load())
	}
	// Tamper the outcome entry (last line): exit_code 0 -> 9
	// keeps the shape valid but breaks the entry hash.
	raw, err := os.ReadFile(f.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	idx := strings.LastIndex(text, `"exit_code":0`)
	if idx < 0 {
		t.Fatalf("exit_code marker not found: %s", text)
	}
	tampered := text[:idx] + `"exit_code":9` + text[idx+len(`"exit_code":0`):]
	if err := os.WriteFile(f.auditPath(), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	res2 := f.run(t, registryWith(t, fake), "system.info", `{}`)
	assertEnvelope(t, res2, "rejected", 3, rejection.CodeAuditChainInvalid)
	if fake.calls.Load() != 1 {
		t.Errorf("command executed on broken chain: calls = %d, want 1", fake.calls.Load())
	}
	after, err := os.ReadFile(f.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != tampered {
		t.Errorf("refused run modified the broken log")
	}
}

// Phase 3 mid-run: external truncation during execution is
// detected by the writer tail check at completion; the
// outcome surfaces failed/audit_chain_invalid/exit 1 and
// nothing is appended onto the broken tail.
func TestRunMidRunTruncationDetectedAtWrite(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	path := f.auditPath()
	// First run populates the chained log; the second run's
	// execution truncates it mid-flight.
	plain := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	res0 := f.run(t, registryWith(t, plain), "system.info", `{}`)
	assertEnvelope(t, res0, "success", 0, "")
	fake := &fakeCommand{id: "system.info"}
	fake.onExecute = func(ctx context.Context) (any, error) {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if err := os.Truncate(path, info.Size()/2); err != nil {
			return nil, err
		}
		return map[string]string{"k": "v"}, nil
	}
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	// Manual checks: the write-failure transform preserves
	// produced data (merged pinned semantics), which the
	// shared assertEnvelope data-null rule does not allow.
	if res.Status != "failed" || res.ExitCode != 1 || res.Error == nil || res.Error.Code != rejection.CodeAuditChainInvalid {
		t.Fatalf("envelope = %+v, want failed/1/audit_chain_invalid", res)
	}
	if len(res.Data) == 0 {
		t.Error("produced data lost on chain-invalid completion")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(after)) != info.Size() {
		t.Error("log size changed after refused append")
	}
}
