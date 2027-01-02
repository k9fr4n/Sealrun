package helperipc_test

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// FuzzUpdatesParamsDecode exercises the strict
// install_updates parameter extractor and the terminal
// result validator against arbitrary bytes (issue #72).
func FuzzUpdatesParamsDecode(f *testing.F) {
	f.Add([]byte(`{"update_ids":["openssl"],"reboot_policy":"never","max_duration_minutes":240}`))
	f.Add([]byte(`{"update_ids":["a","b"],"reboot_policy":"if_required_in_window","max_duration_minutes":15}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		params, ok := helperipc.OperationUpdatesParams(data)
		if ok {
			if len(params.UpdateIDs) < 1 || len(params.UpdateIDs) > 200 {
				t.Fatalf("accepted %d ids", len(params.UpdateIDs))
			}
			if !helperipc.RebootPolicyValid(params.RebootPolicy) {
				t.Fatalf("accepted reboot_policy %q", params.RebootPolicy)
			}
			if params.MaxDurationMinutes < 15 || params.MaxDurationMinutes > 720 {
				t.Fatalf("accepted duration %d", params.MaxDurationMinutes)
			}
			for _, id := range params.UpdateIDs {
				if !helperipc.UpdateIDValid(id) {
					t.Fatalf("accepted id %q", id)
				}
			}
		}
		if parsed, parsedOK := helperipc.ParseUpdatesTerminalResult(data); parsedOK {
			if parsed.Source != "windows_update" && parsed.Source != "packagekit" {
				t.Fatalf("accepted source %q", parsed.Source)
			}
			for _, item := range parsed.Items {
				if !helperipc.UpdatesOutcomeValid(item.Outcome) {
					t.Fatalf("accepted outcome %q", item.Outcome)
				}
			}
		}
	})
}
