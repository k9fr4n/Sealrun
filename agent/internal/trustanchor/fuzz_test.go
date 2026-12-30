package trustanchor

import "testing"

const fuzzBundlePayload = `{"protocol_version":"1","role":"catalogue","bundle_version":1,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-02-01T00:00:00Z","keys":[{"key_id":"0000000000000000000000000000000000000000000000000000000000000000","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","status":"active"}]}`

// FuzzTrustBundleDecode exercises the trust-bundle envelope and
// payload decoders (the rotation publication surface). The seed
// payload is structurally valid; its envelope signature is a zero
// signature because decoding, not trust, is under fuzz here.
func FuzzTrustBundleDecode(f *testing.F) {
	f.Add([]byte(fuzzBundlePayload))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, payload, err := decodeBundleEnvelope(data)
		if err == nil && env != nil && payload != nil {
			_, _ = payloadEntries(payload)
			return
		}
		_, _ = decodeBundlePayload(data)
	})
}
