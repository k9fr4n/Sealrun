package revocation

import "testing"

const fuzzRevocationsResponse = `{"protocol_version":"1","lists":[]}`

// FuzzRevocationsResponseDecode exercises the strict courier
// response decoder for GET /v1/revocations bodies.
func FuzzRevocationsResponseDecode(f *testing.F) {
	f.Add([]byte(fuzzRevocationsResponse))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeRevocationsResponse(data)
	})
}
