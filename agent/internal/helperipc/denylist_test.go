package helperipc_test

// Issue #70 denylist and reboot-parameter tests: the
// GOOS-parameterised pure core is exercised for both
// platform lists on any host, and the strict reboot
// parameter extraction (both fields required, plain-int
// delay bounds, reason enum) is table-tested plus fuzzed.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// The exhaustive both-platform denylist table lives in
// denylist_internal_test.go (same-package, through the
// GOOS-parameterised core); here the exported predicate is
// checked for host-independent rules.
func TestServiceDeniedHostRules(t *testing.T) {
	if helperipc.ServiceDenied("w32time") {
		t.Error("w32time must not be denied on any platform list")
	}
	if helperipc.ServiceDenied("sshd") || helperipc.ServiceDenied("Spooler") ||
		helperipc.ServiceDenied("my-service_1") || helperipc.ServiceDenied("") {
		t.Error("ordinary service names must not be denied")
	}
}

// TestOperationRebootParamsStrict covers the strict
// extraction: exactly the two fields, both required.
func TestOperationRebootParamsStrict(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		ok     bool
		delay  int64
		reason string
	}{
		{"valid defaults form", `{"delay_seconds":300,"reason_code":"operator_request"}`, true, 300, "operator_request"},
		{"valid maintenance min", `{"delay_seconds":60,"reason_code":"maintenance"}`, true, 60, "maintenance"},
		{"valid updates max", `{"delay_seconds":604800,"reason_code":"updates"}`, true, 604800, "updates"},
		{"missing reason", `{"delay_seconds":300}`, false, 0, ""},
		{"missing delay", `{"reason_code":"updates"}`, false, 0, ""},
		{"empty", `{}`, false, 0, ""},
		{"delay too small", `{"delay_seconds":59,"reason_code":"updates"}`, false, 0, ""},
		{"delay zero", `{"delay_seconds":0,"reason_code":"updates"}`, false, 0, ""},
		{"delay too large", `{"delay_seconds":604801,"reason_code":"updates"}`, false, 0, ""},
		{"delay float", `{"delay_seconds":300.0,"reason_code":"updates"}`, false, 0, ""},
		{"delay exponent", `{"delay_seconds":3e2,"reason_code":"updates"}`, false, 0, ""},
		{"delay string", `{"delay_seconds":"300","reason_code":"updates"}`, false, 0, ""},
		{"delay negative", `{"delay_seconds":-5,"reason_code":"updates"}`, false, 0, ""},
		{"reason unknown", `{"delay_seconds":300,"reason_code":"now"}`, false, 0, ""},
		{"reason case", `{"delay_seconds":300,"reason_code":"Maintenance"}`, false, 0, ""},
		{"reason type", `{"delay_seconds":300,"reason_code":1}`, false, 0, ""},
		{"extra field", `{"delay_seconds":300,"reason_code":"updates","message":"hi"}`, false, 0, ""},
		{"duplicate key", `{"delay_seconds":300,"delay_seconds":60,"reason_code":"updates"}`, false, 0, ""},
		{"not object", `[300]`, false, 0, ""},
		{"null", `null`, false, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			delay, reason, ok := helperipc.OperationRebootParams(json.RawMessage(tc.raw))
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (delay=%d reason=%q)", ok, tc.ok, delay, reason)
			}
			if ok && (delay != tc.delay || reason != tc.reason) {
				t.Errorf("got %d/%q, want %d/%q", delay, reason, tc.delay, tc.reason)
			}
		})
	}
}

func TestOperationResponseDetailDecode(t *testing.T) {
	mk := func(detail string) string {
		return `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","status":"failed","reason_code":"execution_failed","audit_id":"00000000-0000-4000-8000-0000000000f1","completed_at":"2026-01-01T00:00:00Z","operation_state":"failed","phase":"terminal","percent":null,"detail":` + detail + `}`
	}
	resp, err := helperipc.DecodeOperationResponse([]byte(mk(`"service_not_found"`)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Detail == nil || *resp.Detail != "service_not_found" {
		t.Fatalf("detail = %v", resp.Detail)
	}
	resp, err = helperipc.DecodeOperationResponse([]byte(mk(`null`)))
	if err != nil || resp.Detail != nil {
		t.Fatalf("null detail: resp=%+v err=%v", resp, err)
	}
	for _, bad := range []string{`"Bad Detail"`, `""`, `"9lives"`, `42`, `true`, `"a b"`, `"` + strings.Repeat("x", 65) + `"`} {
		if _, err := helperipc.DecodeOperationResponse([]byte(mk(bad))); err == nil {
			t.Errorf("detail %s must be refused", bad)
		}
	}
	// The pre-#70 nine-field shape (no detail) no longer decodes.
	nine := strings.Replace(mk(`null`), `,"detail":null`, "", 1)
	if _, err := helperipc.DecodeOperationResponse([]byte(nine)); err == nil {
		t.Error("nine-field response without detail must be refused")
	}
	// Marshal always emits detail (null when unset).
	out, err := (&helperipc.OperationResponse{
		Version: 1, RequestID: "00000000-0000-4000-8000-0000000000e1", Status: "ok",
		AuditID: "00000000-0000-4000-8000-0000000000f1", OperationState: "running", Phase: "queued",
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"detail":null`) {
		t.Errorf("marshal = %s, want detail:null present", out)
	}
}

// FuzzOperationRebootParamsDecode exercises the strict
// reboot-parameter extraction: it must never panic and must
// only accept in-range plain-integer delays with a pinned
// reason enum.
func FuzzOperationRebootParamsDecode(f *testing.F) {
	f.Add([]byte(`{"delay_seconds":300,"reason_code":"operator_request"}`))
	f.Add([]byte(`{"delay_seconds":0}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		delay, reason, ok := helperipc.OperationRebootParams(json.RawMessage(data))
		if !ok {
			return
		}
		if delay < 60 || delay > 604800 {
			t.Fatalf("accepted out-of-range delay %d from %q", delay, data)
		}
		switch reason {
		case "maintenance", "updates", "operator_request":
		default:
			t.Fatalf("accepted reason %q", reason)
		}
	})
}
