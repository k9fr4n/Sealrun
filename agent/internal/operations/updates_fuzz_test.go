package operations

import (
	"encoding/json"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// FuzzTerminalResultDecode exercises the per-family
// terminal-result validation (issue #72): the
// updates_install five-field object must parse only in
// its strict shape, and a parsed object must re-validate
// after re-marshalling.
func FuzzTerminalResultDecode(f *testing.F) {
	f.Add([]byte(`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"openssl","category":"security","outcome":"installed"}]}`))
	f.Add([]byte(`{"source":"windows_update","reboot_policy":"schedule_separately","reboot_pending":true,"reboot_performed":false,"items":[{"update_id":"a:1","category":null,"outcome":"eula_required"}]}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, ok := helperipc.ParseUpdatesTerminalResult(data)
		if !ok {
			return
		}
		raw, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		if !helperipc.ValidateUpdatesTerminalResult(raw) {
			t.Fatalf("re-marshalled result %s no longer validates", raw)
		}
		// Queue-level validation of the same bytes as a
		// terminal updates_install update must agree.
		update := Update{
			OperationID: seqUUID(1), JobID: seqUUID(2), CommandID: "updates.install",
			Family: FamilyUpdatesInstall, Seq: 1, State: StateSucceeded, Phase: "terminal",
			ExecuteAt: "2026-12-29T10:00:00Z", UpdatedAt: "2026-12-29T10:01:00Z",
			Result: data,
		}
		if err := validateUpdate(update); err != nil {
			t.Fatalf("validateUpdate refused a parsed result: %v", err)
		}
	})
}
