package transport

import (
	"encoding/json"
	"testing"
	"time"
)

// operationsAdvProvider adds the phase-4B opt-in advertisement
// and counters to the fake heartbeat provider.
type operationsAdvProvider struct {
	fakeProvider
	advertised bool
	active     int
	unacked    int
}

func (p operationsAdvProvider) OperationsAdvertised() bool { return p.advertised }
func (p operationsAdvProvider) OperationsCounters() (int, int) {
	return p.active, p.unacked
}

// TestParseHeartbeatOperationsV1 pins amendment A response
// parsing: operations_v1 is an optional boolean mirroring
// events_v1; absent and false both mean no opt-in, any other
// type rejects the whole response.
func TestParseHeartbeatOperationsV1(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
		ok   bool
	}{
		{"absent", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z"}`, false, true},
		{"true", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":true}`, true, true},
		{"false", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":false}`, false, true},
		{"string", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":"yes"}`, false, false},
		{"null", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":null}`, false, false},
		{"number", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":1}`, false, false},
		{"object", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","operations_v1":{"state":"running"}}`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := parseHeartbeatResponse([]byte(tc.body))
			if !tc.ok {
				if err == nil {
					t.Fatalf("invalid operations_v1 accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid response rejected: %v", err)
			}
			if resp.OperationsV1 != tc.want {
				t.Fatalf("OperationsV1 = %v, want %v", resp.OperationsV1, tc.want)
			}
		})
	}
}

// TestHeartbeatOperationsOptInShape pins the announcement rule:
// operations.v1 and the operations counters object appear
// exactly when the provider reports opt-in, clamped to the
// 64-operation bound; before opt-in neither appears and the
// request carries no operations field at all.
func TestHeartbeatOperationsOptInShape(t *testing.T) {
	cases := []struct {
		name     string
		provider StatusProvider
		wantCap  bool
		wantOps  bool
	}{
		{"advertised", operationsAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: true, active: 2, unacked: 1}, true, true},
		{"not advertised", operationsAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: false}, false, false},
		{"provider without method", fakeProvider{catalogue: 1}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := makeTestCA(t, "pinned CA")
			fx := newHBFixture(t, ca, goodServerCert(t, ca))
			client, _ := heartbeatClient(t, fx, ca)
			if _, err := client.Heartbeat(t.Context(), tc.provider, time.Now(), 60*time.Second); err != nil {
				t.Fatal(err)
			}
			body, _, _ := fx.snapshot()
			var fields map[string]any
			if err := json.Unmarshal(body, &fields); err != nil {
				t.Fatal(err)
			}
			caps, _ := fields["capabilities"].([]any)
			hasCap := false
			for _, cap := range caps {
				if cap == "operations.v1" {
					hasCap = true
				}
			}
			if hasCap != tc.wantCap {
				t.Fatalf("capabilities = %v, operations.v1 present=%v want %v", caps, hasCap, tc.wantCap)
			}
			opsRaw, hasOps := fields["operations"]
			if hasOps != tc.wantOps {
				t.Fatalf("operations field present=%v want %v (body %s)", hasOps, tc.wantOps, body)
			}
			if tc.wantOps {
				ops, ok := opsRaw.(map[string]any)
				if !ok || len(ops) != 2 || ops["active"] != float64(2) || ops["unacked_terminal"] != float64(1) {
					t.Fatalf("operations = %v, want exactly {active:2, unacked_terminal:1}", opsRaw)
				}
			}
			if len(body) > maxHeartbeatRequestBytes {
				t.Fatalf("heartbeat body %d bytes exceeds cap", len(body))
			}
		})
	}
	// Clamping: out-of-bound counters never leave the agent.
	t.Run("counters clamped", func(t *testing.T) {
		ca := makeTestCA(t, "pinned CA")
		fx := newHBFixture(t, ca, goodServerCert(t, ca))
		client, _ := heartbeatClient(t, fx, ca)
		provider := operationsAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: true, active: -5, unacked: 999}
		if _, err := client.Heartbeat(t.Context(), provider, time.Now(), 60*time.Second); err != nil {
			t.Fatal(err)
		}
		body, _, _ := fx.snapshot()
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		ops, _ := fields["operations"].(map[string]any)
		if ops["active"] != float64(0) || ops["unacked_terminal"] != float64(64) {
			t.Fatalf("clamped operations = %v, want {0, 64}", ops)
		}
	})
}
