package helperipc_test

// Framing known-answers, strict-decoding tables, grammar and
// digest recomputation tests for the typed IPC protocol
// (issue #40).

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const testEnvelope = `{"payloadType":"x","payload":"e30=","signatures":[{"keyid":"` +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	`","sig":"` + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" + `"}]}`

func validRequestMap() map[string]any {
	return map[string]any{
		"version":                1,
		"request_id":             "00000000-0000-4000-8000-0000000000b1",
		"operation":              "restart_service",
		"parameters":             map[string]any{"service_name": "svc1"},
		"job_id":                 "00000000-0000-4000-8000-000000000001",
		"machine_id":             "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
		"command_id":             "service.restart",
		"catalogue_version":      3,
		"parameters_sha256":      strings.Repeat("ab", 32),
		"operator_authorisation": json.RawMessage(testEnvelope),
		"deadline_at":            "2026-12-29T10:00:30Z",
	}
}

func mustFrame(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := validRequestMap()
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFramingKnownAnswers(t *testing.T) {
	// Big-endian prefix: "hi" is length 2 => 00 00 00 02.
	var buf bytes.Buffer
	if err := helperipc.WriteFrame(&buf, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.Bytes(), []byte{0, 0, 0, 2, 'h', 'i'}; !bytes.Equal(got, want) {
		t.Errorf("frame = %v, want %v", got, want)
	}
	if n := binary.BigEndian.Uint32([]byte{0x00, 0x00, 0x40, 0x00}); n != 16384 {
		t.Fatalf("16384 prefix decode sanity = %d", n)
	}
	// Maximum frame (16384) accepted end to end.
	body := bytes.Repeat([]byte("a"), helperipc.MaxFrame)
	buf.Reset()
	if err := helperipc.WriteFrame(&buf, body); err != nil {
		t.Fatal(err)
	}
	got, err := helperipc.ReadFrame(&buf)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("max frame roundtrip err=%v len=%d", err, len(got))
	}
	// 16385 refused from the prefix alone: the reader holds
	// only the prefix, so any body read would EOF with a
	// different error; ErrFrameLength proves prefix refusal.
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], helperipc.MaxFrame+1)
	if _, err := helperipc.ReadFrame(bytes.NewReader(prefix[:])); !errors.Is(err, helperipc.ErrFrameLength) {
		t.Errorf("16385 err = %v, want ErrFrameLength", err)
	}
	// Zero length refused from the prefix.
	binary.BigEndian.PutUint32(prefix[:], 0)
	if _, err := helperipc.ReadFrame(bytes.NewReader(prefix[:])); !errors.Is(err, helperipc.ErrFrameLength) {
		t.Errorf("zero length err = %v, want ErrFrameLength", err)
	}
	// Truncated body and truncated prefix are read errors.
	binary.BigEndian.PutUint32(prefix[:], 8)
	truncated := append(append([]byte(nil), prefix[:]...), 'a', 'b')
	if _, err := helperipc.ReadFrame(bytes.NewReader(truncated)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated body err = %v, want ErrUnexpectedEOF", err)
	}
	if _, err := helperipc.ReadFrame(bytes.NewReader(prefix[:2])); err == nil {
		t.Error("truncated prefix err = nil, want error")
	}
	// WriteFrame refuses out-of-range payloads writing nothing.
	buf.Reset()
	if err := helperipc.WriteFrame(&buf, nil); !errors.Is(err, helperipc.ErrFrameLength) {
		t.Errorf("empty write err = %v, want ErrFrameLength", err)
	}
	if err := helperipc.WriteFrame(&buf, make([]byte, helperipc.MaxFrame+1)); !errors.Is(err, helperipc.ErrFrameLength) {
		t.Errorf("oversized write err = %v, want ErrFrameLength", err)
	}
	if buf.Len() != 0 {
		t.Errorf("refused writes wrote %d bytes, want 0", buf.Len())
	}
}

func TestDecodeRequestValidRoundtrip(t *testing.T) {
	frame := mustFrame(t, nil)
	req, err := helperipc.DecodeRequest(frame)
	if err != nil {
		t.Fatalf("valid request decode: %v", err)
	}
	if !req.ValidateSchema() {
		t.Fatalf("valid request failed schema: %+v", req)
	}
	if string(req.OperatorAuthorisation) != testEnvelope {
		t.Errorf("envelope bytes = %q, want exact %q", req.OperatorAuthorisation, testEnvelope)
	}
	out, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	req2, err := helperipc.DecodeRequest(out)
	if err != nil || req2.RequestID != req.RequestID || req2.Parameters.ServiceName != "svc1" {
		t.Errorf("marshal roundtrip = %+v err=%v", req2, err)
	}
	// Marshal is deterministic (pinned field order).
	out2, _ := req.Marshal()
	if !bytes.Equal(out, out2) {
		t.Error("marshal not deterministic")
	}
}

func TestDecodeRequestStrictRejections(t *testing.T) {
	cases := []struct {
		name  string
		frame func(t *testing.T) []byte
	}{
		{"duplicate key", func(t *testing.T) []byte {
			return []byte(`{"version":1,"version":1,"request_id":"x"}`)
		}},
		{"unknown top field", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["extra"] = 1 })
		}},
		{"null required field", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["job_id"] = nil })
		}},
		{"missing field", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { delete(m, "machine_id") })
		}},
		{"trailing bytes", func(t *testing.T) []byte {
			return append(mustFrame(t, nil), []byte(` {}`)...)
		}},
		{"non-integer version float", func(t *testing.T) []byte {
			raw := mustFrame(t, nil)
			return bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1.0`), 1)
		}},
		{"non-integer version exponent", func(t *testing.T) []byte {
			raw := mustFrame(t, nil)
			return bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1e3`), 1)
		}},
		{"string version", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["version"] = "1" })
		}},
		{"negative catalogue", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["catalogue_version"] = -1 })
		}},
		{"extra parameter", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) {
				m["parameters"] = map[string]any{"service_name": "svc1", "timeout": 5}
			})
		}},
		{"missing parameter", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["parameters"] = map[string]any{} })
		}},
		{"null parameters", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["parameters"] = nil })
		}},
		{"array parameters", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["parameters"] = []any{"svc1"} })
		}},
		{"null envelope", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["operator_authorisation"] = nil })
		}},
		{"scalar envelope", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["operator_authorisation"] = "x" })
		}},
		{"deadline with offset", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["deadline_at"] = "2026-12-29T12:00:30+02:00" })
		}},
		{"deadline non-utc space form", func(t *testing.T) []byte {
			return mustFrame(t, func(m map[string]any) { m["deadline_at"] = "2026-12-29 10:00:30Z" })
		}},
		{"NUL in service name", func(t *testing.T) []byte {
			raw := mustFrame(t, nil)
			return bytes.Replace(raw, []byte(`"svc1"`), []byte(`"svc\u00001"`), 1)
		}},
		{"invalid UTF-8", func(t *testing.T) []byte {
			raw := mustFrame(t, nil)
			return bytes.Replace(raw, []byte(`"svc1"`), []byte{'"', 's', 'v', 0xff, '"'}, 1)
		}},
		{"BOM", func(t *testing.T) []byte {
			return append([]byte{0xEF, 0xBB, 0xBF}, mustFrame(t, nil)...)
		}},
		{"duplicate parameter key", func(t *testing.T) []byte {
			raw := mustFrame(t, nil)
			return bytes.Replace(raw, []byte(`{"service_name":"svc1"}`),
				[]byte(`{"service_name":"svc1","service_name":"svc2"}`), 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if req, err := helperipc.DecodeRequest(tc.frame(t)); err == nil {
				t.Errorf("decode accepted (%+v), want refusal", req)
			}
		})
	}
}

func TestValidateSchemaRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"version 2", func(m map[string]any) { m["version"] = 2 }},
		{"version 0", func(m map[string]any) { m["version"] = 0 }},
		{"version -1", func(m map[string]any) { m["version"] = -1 }},
		{"malformed request_id", func(m map[string]any) { m["request_id"] = "not-a-uuid" }},
		{"non-v4 request_id", func(m map[string]any) { m["request_id"] = "00000000-0000-1000-8000-0000000000b1" }},
		{"uppercase job_id", func(m map[string]any) { m["job_id"] = "00000000-0000-4000-8000-00000000000A" }},
		{"operation apply_update", func(m map[string]any) { m["operation"] = "apply_update" }},
		{"operation run_command", func(m map[string]any) { m["operation"] = "run_command" }},
		{"command mismatch", func(m map[string]any) { m["command_id"] = "service.stop" }},
		{"catalogue zero", func(m map[string]any) { m["catalogue_version"] = 0 }},
		{"digest uppercase", func(m map[string]any) { m["parameters_sha256"] = strings.Repeat("AB", 32) }},
		{"digest short", func(m map[string]any) { m["parameters_sha256"] = "abcd" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := helperipc.DecodeRequest(mustFrame(t, tc.mutate))
			if err != nil {
				t.Fatalf("strict decode failed (%v); schema case must decode structurally", err)
			}
			if req.ValidateSchema() {
				t.Errorf("schema accepted %+v, want refusal", req)
			}
		})
	}
}

func TestServiceNameGrammar(t *testing.T) {
	valid := []string{"a", "svc1", "_svc", "9lives", "a.b-c_d@e", strings.Repeat("x", 128), "A0_.-@"}
	for _, s := range valid {
		if !helperipc.ServiceNameValid(s) {
			t.Errorf("valid name %q refused", s)
		}
	}
	invalid := []string{"", "-lead", ".lead", "svc/name", `svc\name`, "svc:name", "svc name", "svc;rm", "svc$", "svc*", "svc?", "svc!", "svc%", "svc(", "svc)", "svc+", "svc=", "svc,", "svc'", `svc"`, "svc#", "svc~", "svc`", "é", strings.Repeat("x", 129), "svc\n", "sshd.service", "x.service"}
	for _, s := range invalid {
		if helperipc.ServiceNameValid(s) {
			t.Errorf("invalid name %q accepted", s)
		}
	}
}

func TestParametersDigestKnownAnswer(t *testing.T) {
	// Independent literal: canonical bytes of {"service_name":"svc1"}.
	sum := sha256.Sum256([]byte(`{"service_name":"svc1"}`))
	want := hex.EncodeToString(sum[:])
	got, err := helperipc.ParametersDigest("svc1")
	if err != nil || got != want {
		t.Errorf("digest = %q err=%v, want %q", got, err, want)
	}
	sum2 := sha256.Sum256([]byte(`{"service_name":"a.b-c_d@e9"}`))
	want2 := hex.EncodeToString(sum2[:])
	got2, _ := helperipc.ParametersDigest("a.b-c_d@e9")
	if got2 != want2 {
		t.Errorf("digest2 = %q, want %q", got2, want2)
	}
}

func TestDecodeResponseInvariants(t *testing.T) {
	valid := &helperipc.Response{
		Version: 1, RequestID: "00000000-0000-4000-8000-0000000000b1",
		Status: "ok", ReasonCode: "", AuditID: "00000000-0000-4000-8000-0000000000c1",
		CompletedAt: time.Date(2026, 12, 29, 10, 0, 5, 0, time.UTC),
	}
	raw, err := valid.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := helperipc.DecodeResponse(raw)
	if err != nil || resp.AuditID != valid.AuditID {
		t.Fatalf("valid ok response = %+v err=%v", resp, err)
	}
	rejected := *valid
	rejected.Status = "rejected"
	rejected.ReasonCode = "helper_rejected"
	raw, _ = rejected.Marshal()
	if _, err := helperipc.DecodeResponse(raw); err != nil {
		t.Errorf("valid rejected response: %v", err)
	}
	marshalResp := func(mutate func(*helperipc.Response)) []byte {
		r := *valid
		mutate(&r)
		b, _ := r.Marshal()
		return b
	}
	bad := []struct {
		name  string
		frame []byte
	}{
		{"ok with reason", marshalResp(func(r *helperipc.Response) { r.ReasonCode = "helper_rejected" })},
		{"rejected empty reason", marshalResp(func(r *helperipc.Response) { r.Status = "failed" })},
		{"unknown code", marshalResp(func(r *helperipc.Response) { r.ReasonCode = "bogus_code" })},
		{"helper_unavailable on wire", marshalResp(func(r *helperipc.Response) { r.ReasonCode = "helper_unavailable" })},
		{"bad status", marshalResp(func(r *helperipc.Response) { r.Status = "done" })},
		{"version 2", marshalResp(func(r *helperipc.Response) { r.Version = 2 })},
		{"unknown field", []byte(`{"version":1,"request_id":"00000000-0000-4000-8000-0000000000b1","status":"ok","reason_code":"","audit_id":"00000000-0000-4000-8000-0000000000c1","completed_at":"2026-12-29T10:00:05Z","detail":"x"}`)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if resp, err := helperipc.DecodeResponse(tc.frame); err == nil {
				t.Errorf("accepted %+v, want refusal", resp)
			}
		})
	}
}

// TestWindowsPipeAccessMaskPinned pins amendment D' on the
// shared-contract side: the agent mask is exactly 0x00100183
// (read/write data, read/write attributes, synchronize) with
// no create-instance bit, and the SDDL the helper builds from
// it is byte-exact.
func TestWindowsPipeAccessMaskPinned(t *testing.T) {
	if helperipc.WindowsPipeAgentAccessMask != 0x00100183 {
		t.Fatalf("WindowsPipeAgentAccessMask = %#08x, want 0x00100183", helperipc.WindowsPipeAgentAccessMask)
	}
	if helperipc.WindowsPipeAgentAccessMask&0x0004 != 0 {
		t.Fatalf("agent mask %#08x carries FILE_CREATE_PIPE_INSTANCE", helperipc.WindowsPipeAgentAccessMask)
	}
	const agentSID = "S-1-5-80-787705517-2111034572-353041054-934407914-43127423"
	want := "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100183;;;" + agentSID + ")"
	if got := helperipc.WindowsPipeSDDL(agentSID); got != want {
		t.Fatalf("WindowsPipeSDDL = %q, want %q", got, want)
	}
}
