package transport

import "testing"

const fuzzHeartbeatResponse = `{"protocol_version":"1","server_time":"2026-01-01T00:00:00Z"}`

// FuzzHeartbeatResponseDecode exercises the strict heartbeat
// response parser, including its hint fields.
func FuzzHeartbeatResponseDecode(f *testing.F) {
	f.Add([]byte(fuzzHeartbeatResponse))
	f.Add([]byte(`{"protocol_version":"1","server_time":"2026-01-01T00:00:00Z","next_heartbeat_seconds":60,"catalogue_version":2,"jobs_available":true}`))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseHeartbeatResponse(data)
	})
}
