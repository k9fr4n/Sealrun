package helperipc_test

import (
	"bytes"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const fuzzRestartFrame = `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","operation":"restart_service","parameters":{"service_name":"sshd"},"job_id":"00000000-0000-4000-8000-0000000000b1","machine_id":"00000000-0000-4000-8000-0000000000aa","command_id":"service.restart","catalogue_version":1,"parameters_sha256":"0000000000000000000000000000000000000000000000000000000000000000","operator_authorisation":{"payloadType":"application/vnd.sealrun.operator-authorisation.v1+json","payload":"e30=","signatures":[{"keyid":"0000000000000000000000000000000000000000000000000000000000000000","sig":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]},"deadline_at":"2026-01-01T00:01:00Z"}`

const fuzzApplyUpdateFrame = `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","operation":"apply_update","machine_id":"00000000-0000-4000-8000-0000000000aa","manifest_payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000","from_build":1000,"to_build":1001,"deadline_at":"2026-01-01T00:01:00Z"}`

const fuzzResponseFrame = `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","status":"ok","reason_code":"","audit_id":"00000000-0000-4000-8000-0000000000f1","completed_at":"2026-01-01T00:00:00Z"}`

// FuzzHelperIPCRequestDecode exercises both strict request-shape
// decoders: the restart_service shape and the apply_update shape.
func FuzzHelperIPCRequestDecode(f *testing.F) {
	f.Add([]byte(fuzzRestartFrame))
	f.Add([]byte(fuzzApplyUpdateFrame))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = helperipc.DecodeRequest(data)
		_, _ = helperipc.DecodeApplyUpdateRequest(data)
		// The framing layer itself: ReadFrame over the same
		// bytes must never panic on any prefix.
		_, _ = helperipc.ReadFrame(bytes.NewReader(data))
	})
}

// FuzzHelperIPCResponseDecode exercises the strict response decoder.
func FuzzHelperIPCResponseDecode(f *testing.F) {
	f.Add([]byte(fuzzResponseFrame))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = helperipc.DecodeResponse(data)
	})
}

const fuzzOperationFrame = `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","operation":"start_service","parameters":{"service_name":"sshd"},"job_id":"00000000-0000-4000-8000-0000000000b1","machine_id":"00000000-0000-4000-8000-0000000000aa","command_id":"service.start","catalogue_version":1,"parameters_sha256":"0000000000000000000000000000000000000000000000000000000000000000","operator_authorisation":{},"deadline_at":"2026-01-01T00:01:00Z","operation_id":"00000000-0000-4000-8000-0000000000c1","execute_at":"2026-01-01T00:00:00Z"}`

const fuzzOperationResponseFrame = `{"version":1,"request_id":"00000000-0000-4000-8000-0000000000e1","status":"ok","reason_code":"","audit_id":"00000000-0000-4000-8000-0000000000f1","completed_at":"2026-01-01T00:00:00Z","operation_state":"running","phase":"queued","percent":null,"detail":"started"}`

// FuzzOperationRequestDecode exercises the long-operation
// request and response decoders (issue #69).
func FuzzOperationRequestDecode(f *testing.F) {
	f.Add([]byte(fuzzOperationFrame))
	f.Add([]byte(fuzzOperationResponseFrame))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = helperipc.DecodeOperationRequest(data)
		_, _ = helperipc.DecodeOperationResponse(data)
	})
}
