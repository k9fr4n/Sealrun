package verify

import "testing"

const fuzzRevocationPayload = `{"format_version":1,"root_role":"operator","signer_key_id":"0000000000000000000000000000000000000000000000000000000000000000","list_version":1,"issued_at":"2026-01-01T00:00:00Z","next_update":"2026-01-02T00:00:00Z","entries":[]}`

const fuzzEmergencyFile = `{"format_version":1,"entries":[]}`

// FuzzRevocationListDecode exercises the revocation envelope,
// payload and emergency-file decoders.
func FuzzRevocationListDecode(f *testing.F) {
	f.Add([]byte(fuzzRevocationPayload))
	f.Add([]byte(fuzzEmergencyFile))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, ok := DecodeEnvelope(data)
		if ok && env != nil {
			if payload, err := DecodePayload(env.Payload); err == nil && payload != nil {
				_ = NewEntrySet(payload.Entries)
			}
		}
		if payload, err := DecodePayload(data); err == nil && payload != nil {
			_ = NewEntrySet(payload.Entries)
		}
		_, _ = ParseEmergency(data)
	})
}
