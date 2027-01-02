package helperipc_test

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const fuzzTerminateParams = `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`

// FuzzTerminateParamsDecode exercises the strict terminate
// parameter extractor against arbitrary bytes (issue #71).
func FuzzTerminateParamsDecode(f *testing.F) {
	f.Add([]byte(fuzzTerminateParams))
	f.Add([]byte(`{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":true,"session_id":7}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		params, ok := helperipc.OperationTerminateParams(data)
		if ok {
			if params.PID < 2 || params.PID > 4194304 {
				t.Fatalf("accepted out-of-range pid %d", params.PID)
			}
			if !helperipc.ProcessNameValid(params.ProcessName) {
				t.Fatalf("accepted invalid process_name %q", params.ProcessName)
			}
			if !helperipc.StartedAtFormValid(params.StartedAt) {
				t.Fatalf("accepted invalid started_at %q", params.StartedAt)
			}
		}
		_ = helperipc.TerminateLockKey(data)
	})
}
