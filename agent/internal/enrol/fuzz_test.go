package enrol

import "testing"

const fuzzEnrolmentJSON = `{"protocol_version":"1","machine_id":"00000000-0000-4000-8000-0000000000aa","server_url":"https://localhost","ca_fingerprint":"0000000000000000000000000000000000000000000000000000000000000000","job_signing_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","job_signing_key_id":"0000000000000000000000000000000000000000000000000000000000000000","enrolled_at":"2026-01-01T00:00:00Z"}`

// FuzzEnrolmentStateDecode exercises the strict enrolment state
// file parser.
func FuzzEnrolmentStateDecode(f *testing.F) {
	f.Add([]byte(fuzzEnrolmentJSON))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseEnrolmentJSON(data)
	})
}
