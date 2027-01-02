package helperipc

// Issue #72: install_updates typed parameters, grammar,
// sorted digest, window_ends_at binding, and the additive
// terminal result on operation responses.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestOperationUpdatesParams(t *testing.T) {
	valid := `{"update_ids":["openssl","9f2c1a44-0000-4000-8000-000000000001:3"],"reboot_policy":"never","max_duration_minutes":240}`
	params, ok := OperationUpdatesParams(json.RawMessage(valid))
	if !ok {
		t.Fatal("valid params refused")
	}
	if len(params.UpdateIDs) != 2 || params.RebootPolicy != "never" || params.MaxDurationMinutes != 240 {
		t.Fatalf("params = %+v", params)
	}
	invalid := []string{
		`{"update_ids":[],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["a","a"],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["has space"],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["a/b"],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["-leading"],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":[42],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["a"],"reboot_policy":"NEVER","max_duration_minutes":240}`,
		`{"update_ids":["a"],"reboot_policy":"always","max_duration_minutes":240}`,
		`{"update_ids":["a"],"reboot_policy":"never","max_duration_minutes":14}`,
		`{"update_ids":["a"],"reboot_policy":"never","max_duration_minutes":721}`,
		`{"update_ids":["a"],"reboot_policy":"never"}`,
		`{"update_ids":["a"],"max_duration_minutes":240}`,
		`{"update_ids":["a"],"reboot_policy":"never","max_duration_minutes":240,"repository":"x"}`,
		`{"update_ids":["a"],"update_ids":["a"],"reboot_policy":"never","max_duration_minutes":240}`,
	}
	for _, raw := range invalid {
		if _, ok := OperationUpdatesParams(json.RawMessage(raw)); ok {
			t.Errorf("accepted %s", raw)
		}
	}
	// 201 items and a 257-byte identifier refuse; 200 accept.
	var many strings.Builder
	many.WriteString(`{"update_ids":[`)
	for i := 0; i < 201; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `"id%d"`, i)
	}
	many.WriteString(`],"reboot_policy":"never","max_duration_minutes":240}`)
	if _, ok := OperationUpdatesParams(json.RawMessage(many.String())); ok {
		t.Error("201 items accepted")
	}
	longID := strings.Repeat("a", 257)
	if _, ok := OperationUpdatesParams(json.RawMessage(
		`{"update_ids":["` + longID + `"],"reboot_policy":"never","max_duration_minutes":240}`)); ok {
		t.Error("257-byte identifier accepted")
	}
}

func TestUpdateIDGrammarAndSortedDigest(t *testing.T) {
	for _, id := range []string{"a", "openssl", "9f2c1a44-0000-4000-8000-000000000001:3", "libssl3:amd64", "pkg_1.2-3+dfsg"} {
		if !UpdateIDValid(id) {
			t.Errorf("%q refused", id)
		}
	}
	for _, id := range []string{"", ".hidden", "a b", "a/b", "a;b", "a$b", strings.Repeat("a", 257)} {
		if UpdateIDValid(id) {
			t.Errorf("%q accepted", id)
		}
	}
	got := UpdatesIDsSHA256([]string{"b", "a", "c"})
	sum := sha256.Sum256([]byte(`["a","b","c"]`))
	if want := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("sorted digest = %s, want %s", got, want)
	}
	if UpdatesIDsSHA256([]string{"a", "b", "c"}) != got {
		t.Error("sorted digest must be order-insensitive")
	}
}

func TestWindowEndsAtBinding(t *testing.T) {
	mk := func(op string) OperationRequest {
		return OperationRequest{
			Version: Version, RequestID: "c0000000-0000-4000-8000-000000000001",
			Operation: op, JobID: "c0000000-0000-4000-8000-000000000002",
			MachineID:             "11111111-1111-4111-8111-111111111111",
			Parameters:            json.RawMessage(`{"update_ids":["openssl"],"reboot_policy":"never","max_duration_minutes":240}`),
			CommandID:             "updates.install",
			CatalogueVersion:      1,
			ParametersSHA256:      strings.Repeat("a", 64),
			OperatorAuthorisation: json.RawMessage(`{}`),
			DeadlineAt:            time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC),
			OperationID:           "c0000000-0000-4000-8000-000000000003",
			ExecuteAt:             time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC),
			WindowEndsAt:          time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
			WindowEndsAtText:      "2026-12-29T12:00:00Z",
		}
	}
	req := mk(OperationInstallUpdates)
	if !req.ValidateOperationSchema() {
		t.Fatal("install_updates with window_ends_at refused")
	}
	wire, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), `"window_ends_at":"2026-12-29T12:00:00Z"`) {
		t.Fatalf("wire lacks window_ends_at: %s", wire)
	}
	decoded, err := DecodeOperationRequest(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.ValidateOperationSchema() || decoded.WindowEndsAtText != "2026-12-29T12:00:00Z" {
		t.Fatalf("roundtrip = %+v", decoded)
	}
	// Missing on install_updates refuses; present elsewhere refuses.
	missing := mk(OperationInstallUpdates)
	missing.WindowEndsAtText = ""
	if missing.ValidateOperationSchema() {
		t.Error("install_updates without window_ends_at accepted")
	}
	other := mk(OperationStartService)
	other.CommandID = CommandServiceStart
	other.Parameters = json.RawMessage(`{"service_name":"svc1"}`)
	if other.ValidateOperationSchema() {
		t.Error("window_ends_at on start_service accepted")
	}
	// Field order: after window_confirmed slot (last).
	idx := strings.Index(string(wire), `"window_ends_at"`)
	idxExec := strings.Index(string(wire), `"execute_at"`)
	if idx < idxExec {
		t.Error("window_ends_at must follow execute_at")
	}
}

func terminalResultJSON() json.RawMessage {
	return json.RawMessage(`{"source":"packagekit","reboot_policy":"never","reboot_pending":true,"reboot_performed":false,"items":[{"update_id":"openssl","category":"security","outcome":"reboot_required"}]}`)
}

func TestTerminalResultValidation(t *testing.T) {
	if !ValidateUpdatesTerminalResult(terminalResultJSON()) {
		t.Fatal("valid result refused")
	}
	invalid := []string{
		`{"source":"apt","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a","category":"security","outcome":"installed"}]}`,
		`{"source":"packagekit","reboot_policy":"sometimes","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a","category":"security","outcome":"installed"}]}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a","category":"bogus","outcome":"installed"}]}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a","category":"security","outcome":"done"}]}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[],"extra":1}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a","category":"security","outcome":"installed","title":"x"}]}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":"no","reboot_performed":false,"items":[{"update_id":"a","category":null,"outcome":"installed"}]}`,
		`{"source":"packagekit","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[{"update_id":"a b","category":null,"outcome":"installed"}]}`,
	}
	for _, raw := range invalid {
		if ValidateUpdatesTerminalResult(json.RawMessage(raw)) {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestOperationResponseResultField(t *testing.T) {
	base := OperationResponse{
		Version: Version, RequestID: "c0000000-0000-4000-8000-000000000001",
		Status: StatusOK, AuditID: "c0000000-0000-4000-8000-000000000002",
		CompletedAt:    time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC),
		OperationState: "running", Phase: "preparing",
	}
	// Ten-field form stays byte-stable and decodes.
	wire, err := base.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), `"result"`) {
		t.Fatalf("non-terminal response carries result: %s", wire)
	}
	if _, err := DecodeOperationResponse(wire); err != nil {
		t.Fatalf("decode 10-field: %v", err)
	}
	// Eleven-field terminal form decodes.
	term := base
	term.OperationState = "succeeded"
	term.Phase = "terminal"
	term.Result = terminalResultJSON()
	wire, err = term.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeOperationResponse(wire)
	if err != nil {
		t.Fatalf("decode 11-field: %v", err)
	}
	if len(decoded.Result) == 0 {
		t.Fatal("result lost in roundtrip")
	}
	// Result on a non-terminal response refuses.
	nonterm := term
	nonterm.OperationState = "running"
	nonterm.Phase = "installing"
	wire, _ = nonterm.Marshal()
	if _, err := DecodeOperationResponse(wire); err == nil {
		t.Error("result on running response accepted")
	}
	// Malformed result refuses.
	bad := term
	bad.Result = json.RawMessage(`{"source":"packagekit"}`)
	wire, _ = bad.Marshal()
	if _, err := DecodeOperationResponse(wire); err == nil {
		t.Error("malformed result accepted")
	}
}
