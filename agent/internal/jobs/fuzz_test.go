package jobs

import "testing"

// Valid-shaped seed payloads for the job decoders. The signature in
// the envelope seed is a zero signature: decoding (not verification
// against a pinned key) is the surface under fuzz here.
const fuzzJobPayload = `{"protocol_version":"1","job_id":"00000000-0000-4000-8000-0000000000b1","machine_id":"00000000-0000-4000-8000-0000000000aa","command_id":"system.info","parameters":{},"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","catalogue_version":1}`

const fuzzJobBatchPrefix = `{"protocol_version":"1","server_time":"2026-01-01T00:00:00Z","jobs":[`

func FuzzJobEnvelopeDecode(f *testing.F) {
	f.Add(signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(fuzzJobPayload)))
	f.Add([]byte(fuzzJobPayload))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, ok := decodeEnvelope(data)
		if !ok || env == nil {
			// The payload decoder is also a direct surface.
			_, _ = decodePayload(data)
			return
		}
		_, _ = decodePayload(env.payload)
	})
}

func FuzzJobBatchDecode(f *testing.F) {
	envelope := signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(fuzzJobPayload))
	f.Add([]byte(fuzzJobBatchPrefix + string(envelope) + `]}`))
	f.Add([]byte(fuzzJobBatchPrefix + `]}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		envelopes, _, ok := decodeBatch(data)
		if !ok {
			return
		}
		for _, raw := range envelopes {
			if env, ok := decodeEnvelope(raw); ok && env != nil {
				_, _ = decodePayload(env.payload)
			}
		}
	})
}
