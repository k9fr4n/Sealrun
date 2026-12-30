package results

import "testing"

const fuzzResultPayload = `{"protocol_version":"1","job_id":"00000000-0000-4000-8000-0000000000b1","machine_id":"00000000-0000-4000-8000-0000000000aa","command_id":"system.info","catalogue_version":1,"status":"success","exit_code":0,"started_at":"2026-01-01T00:00:00Z","finished_at":"2026-01-01T00:00:00Z","stdout":"","stderr":"","data":{},"agent_version":"0.1.0","error":null}`

const fuzzResultAck = `{"protocol_version":"1","job_id":"00000000-0000-4000-8000-0000000000b1","result_sha256":"0000000000000000000000000000000000000000000000000000000000000000","status":"stored","server_time":"2026-01-01T00:00:00Z"}`

// FuzzResultEnvelopeDecode exercises the result envelope and payload
// decoders used at queue load and transmission time.
func FuzzResultEnvelopeDecode(f *testing.F) {
	f.Add([]byte(fuzzResultPayload))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, keyID, sig, err := decodeEnvelope(data)
		if err == nil {
			_ = keyID
			_ = sig
			_, _ = decodePayload(payload)
			return
		}
		_, _ = decodePayload(data)
	})
}

// FuzzResultAckDecode exercises the strict result-acknowledgement
// parser (the per-family result-ack surface).
func FuzzResultAckDecode(f *testing.F) {
	f.Add([]byte(fuzzResultAck))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseAck(data)
	})
}
