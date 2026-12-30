package operatorauth

import "testing"

const fuzzAuthorisationPayload = `{"protocol_version":"1","authorisation_id":"00000000-0000-4000-8000-0000000000a1","machine_id":"00000000-0000-4000-8000-0000000000aa","job_id":"00000000-0000-4000-8000-0000000000b1","command_id":"service.restart","parameters_sha256":"0000000000000000000000000000000000000000000000000000000000000000","catalogue_version":1,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:05:00Z","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","operator_key_id":"0000000000000000000000000000000000000000000000000000000000000000"}`

// FuzzOperatorAuthorisationDecode exercises the strict envelope and
// payload decoders. Seeds are committed under
// testdata/fuzz/FuzzOperatorAuthorisationDecode.
func FuzzOperatorAuthorisationDecode(f *testing.F) {
	f.Add([]byte(fuzzAuthorisationPayload))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, ok := DecodeEnvelope(data)
		if !ok || env == nil {
			_, _ = DecodePayload(data)
			return
		}
		_, _ = DecodePayload(env.Payload)
		_, _ = CanonicalParameters(env.Payload)
	})
}
