package jobs

// Conformance against the merged protocol job vectors
// (spec/protocol/vectors/job-vectors.json): each vector runs
// through the real pipeline with the vector's pinned TEST-ONLY
// key, machine_id and now, a real-path-published catalogue
// declaring system.info, and the default local policy.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type jobVectorFile struct {
	Vectors []jobVector `json:"vectors"`
}

type jobVector struct {
	Name                  string          `json:"name"`
	Kind                  string          `json:"kind"`
	Schema                string          `json:"schema"`
	Message               json.RawMessage `json:"message"`
	Now                   string          `json:"now"`
	MachineID             string          `json:"machine_id"`
	PinnedPublicKeyBase64 string          `json:"pinned_public_key_base64"`
	PinnedKeyID           string          `json:"pinned_key_id"`
	Expected              struct {
		Outcome string `json:"outcome"`
		Code    string `json:"code"`
		Jobs    []struct {
			Index   int    `json:"index"`
			Outcome string `json:"outcome"`
			Code    string `json:"code"`
		} `json:"jobs"`
	} `json:"expected"`
}

func loadJobVectors(t *testing.T) []jobVector {
	t.Helper()
	path := filepath.Join("..", "..", "..", "spec", "protocol", "vectors", "job-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f jobVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no job vectors loaded")
	}
	return f.Vectors
}

func TestProtocolJobVectors(t *testing.T) {
	for _, vec := range loadJobVectors(t) {
		vec := vec
		t.Run(vec.Name, func(t *testing.T) {
			e := newEnv(t)
			now, err := time.Parse(time.RFC3339, vec.Now)
			if err != nil {
				t.Fatal(err)
			}
			e.setNow(now)
			e.pollerMachineID = vec.MachineID
			pub, err := base64.StdEncoding.DecodeString(vec.PinnedPublicKeyBase64)
			if err != nil {
				t.Fatal(err)
			}
			e.pollerJobPub = pub
			e.pollerJobKeyID = vec.PinnedKeyID
			e.publishStandard(t, 1)
			if vec.Schema == "jobs-response.json" {
				e.fx.serveJobsBody(vec.Message)
			} else {
				e.fx.serveJobsBody(e.batchBody(t, vec.Message))
			}
			p := e.buildPoller(t)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("outcome = %q, want success (processed batch)", outcome)
			}
			events := e.faudit.snapshot()
			admissions := len(e.store.admittedJobs())
			switch {
			case vec.Name == "batch-of-11":
				if admissions != 0 {
					t.Errorf("admissions = %d, want 0", admissions)
				}
				assertSingleUnauthenticated(t, events, rejection.CodeJobInvalid)
			case vec.Name == "batch-one-invalid-sibling":
				if admissions != 1 {
					t.Errorf("admissions = %d, want 1 (valid sibling admitted)", admissions)
				}
				// The invalid sibling carries a script field, validly
				// signed: step-4 job_invalid with the signer pinned.
				if len(events) != 1 {
					t.Fatalf("events = %d, want 1", len(events))
				}
				assertStep4(t, events[0], rejection.CodeJobInvalid)
			case vec.Expected.Outcome == "accept":
				if admissions != 1 || len(events) != 0 {
					t.Errorf("admissions/events = %d/%d, want 1/0", admissions, len(events))
				}
			default: // reject with a single pinned code
				if admissions != 0 || len(events) != 1 {
					t.Fatalf("admissions/events = %d/%d, want 0/1", admissions, len(events))
				}
				want := vec.Expected.Code
				if events[0].ReasonCode != want {
					t.Fatalf("reason_code = %q, want vector %q", events[0].ReasonCode, want)
				}
				switch vec.Name {
				case "lifetime-over-3600s", "script-field-present", "unknown-field-present":
					// Signature verified, payload rules failed: step-4 shape.
					assertStep4(t, events[0], want)
				case "wrong-machine-id":
					assertAuthenticated(t, events[0], want, "9b1c2d3e-4f5a-4b6c-8d7e-000000000002", "system.info", 0, []string{}, sha256Hex([]byte("{}")))
				case "expired-job":
					assertAuthenticated(t, events[0], want, "9b1c2d3e-4f5a-4b6c-8d7e-000000000003", "system.info", 0, []string{}, sha256Hex([]byte("{}")))
				default:
					assertUnauthenticated(t, events[0], want)
				}
			}
		})
	}
}
