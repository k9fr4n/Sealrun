package transport

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
)

// heartbeatClient builds a client (direct material) for fx's URL
// over the pinned CA.
func heartbeatClient(t *testing.T, fx *hbFixture, ca testCA) (*Client, string) {
	t.Helper()
	stateDir := t.TempDir()
	id, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	return client, id.MachineID
}

func TestHeartbeatPayloadGoldenFields(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	client, machineID := heartbeatClient(t, fx, ca)
	provider := fakeProvider{catalogue: 7, completed: 1, rejected: 2, failed: 3}
	started := time.Now().Add(-90 * time.Second)

	result, err := client.Heartbeat(t.Context(), provider, started, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := fx.requestCount(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
	body, header, peerCN := fx.snapshot()
	if peerCN != machineID {
		t.Errorf("peer certificate CN = %q, want machine_id %q (mTLS client cert presented)", peerCN, machineID)
	}

	// Exactly the pinned field set, values checked field by field.
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	// Amendment H (issue #44): the request gains exactly
	// trust_bundle_versions. Issue #45 amendment H adds
	// revocation_versions likewise. Signed-update amendment F
	// adds agent_build_number and update_outcome after
	// revocation_versions.
	wantKeys := []string{"protocol_version", "machine_id", "agent_version", "catalogue_version", "uptime_seconds", "jobs", "capabilities", "trust_bundle_versions", "revocation_versions", "agent_build_number", "update_outcome", "sent_at"}
	if len(fields) != len(wantKeys) {
		t.Fatalf("heartbeat request has %d fields %v, want exactly %v", len(fields), keysOf(fields), wantKeys)
	}
	for _, k := range wantKeys {
		if _, ok := fields[k]; !ok {
			t.Errorf("heartbeat request missing field %q", k)
		}
	}
	if fields["protocol_version"] != "1" {
		t.Errorf("protocol_version = %v, want \"1\"", fields["protocol_version"])
	}
	if fields["machine_id"] != machineID {
		t.Errorf("machine_id = %v, want %q", fields["machine_id"], machineID)
	}
	if fields["agent_version"] != buildinfo.Version {
		t.Errorf("agent_version = %v, want buildinfo %q", fields["agent_version"], buildinfo.Version)
	}
	if fields["catalogue_version"] != float64(7) {
		t.Errorf("catalogue_version = %v, want 7", fields["catalogue_version"])
	}
	uptime, _ := fields["uptime_seconds"].(float64)
	if uptime < 89 || uptime > 120 {
		t.Errorf("uptime_seconds = %v, want about 90 (monotonic process uptime)", uptime)
	}
	jobs, ok := fields["jobs"].(map[string]any)
	if !ok {
		t.Fatalf("jobs = %v, want object", fields["jobs"])
	}
	if len(jobs) != 3 || jobs["completed_total"] != float64(1) || jobs["rejected_total"] != float64(2) || jobs["failed_total"] != float64(3) {
		t.Errorf("jobs = %v, want completed 1 rejected 2 failed 3", jobs)
	}
	caps, ok := fields["capabilities"].([]any)
	// Amendment H and issue #45 capabilities stay unconditional; the
	// list is sorted and adds platform, architecture and commands.
	if fields["agent_build_number"] != float64(0) {
		t.Errorf("agent_build_number = %v, want 0 for a provider without the update hook", fields["agent_build_number"])
	}
	if fields["update_outcome"] != "none" {
		t.Errorf("update_outcome = %v, want none", fields["update_outcome"])
	}
	wantCaps := []any{
		"arch." + runtime.GOARCH,
		"command.certificates.inventory.v1",
		"command.logs.query.v1",
		"command.network.interfaces.v1",
		"command.process.list.v1",
		"command.process.terminate.v1",
		"command.security.posture.v1",
		"command.service.list.v1",
		"command.service.restart.v1",
		"command.service.start.v1",
		"command.service.status.v1",
		"command.service.stop.v1",
		"command.session.list.v1",
		"command.software.inventory.v1",
		"command.storage.volumes.v1",
		"command.system.info.v1",
		"command.system.reboot.v1",
		"command.system.reboot_cancel.v1",
		"command.system.resources.v1",
		"command.updates.install.v1",
		"command.updates.pending.v1",
		"heartbeat.v1",
		"platform." + runtime.GOOS,
		"renewal.v1",
		"revocation.v1",
		"signed-update.v1",
		"trust-rotation.v1",
	}
	if !ok || !slices.Equal(caps, wantCaps) {
		t.Errorf("capabilities = %v, want exactly %v", fields["capabilities"], wantCaps)
	}
	rv, ok := fields["revocation_versions"].(map[string]any)
	if !ok || len(rv) != 5 {
		t.Fatalf("revocation_versions = %v, want exact five-role object", fields["revocation_versions"])
	}
	for _, role := range []string{"catalogue", "job_signing", "operator", "update", "ca"} {
		if rv[role] != float64(0) {
			t.Errorf("revocation_versions[%s] = %v, want 0 (never fetched)", role, rv[role])
		}
	}
	tbv, ok := fields["trust_bundle_versions"].(map[string]any)
	if !ok || len(tbv) != 5 {
		t.Fatalf("trust_bundle_versions = %v, want exact five-role object", fields["trust_bundle_versions"])
	}
	for _, role := range []string{"catalogue", "job_signing", "operator", "update", "ca"} {
		if tbv[role] != float64(0) {
			t.Errorf("trust_bundle_versions[%s] = %v, want 0 (bootstrap only)", role, tbv[role])
		}
	}
	sentAt, ok := fields["sent_at"].(string)
	if !ok || !strings.HasSuffix(sentAt, "Z") {
		t.Errorf("sent_at = %v, want RFC3339 UTC with Z", fields["sent_at"])
	} else if _, err := time.Parse(time.RFC3339, sentAt); err != nil {
		t.Errorf("sent_at does not parse: %v", err)
	}

	// Closed request header set.
	if ct := header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if a := header.Get("Accept"); a != "application/json" {
		t.Errorf("Accept = %q, want application/json", a)
	}
	if ua := header.Get("User-Agent"); ua != "sealrun/"+buildinfo.Version {
		t.Errorf("User-Agent = %q, want sealrun/<version>", ua)
	}
	if rid := header.Get("X-Request-Id"); !isCanonicalUUIDv4(rid) {
		t.Errorf("X-Request-Id = %q, want UUIDv4", rid)
	}
	if auth := header.Get("Authorization"); auth != "" {
		t.Errorf("Authorization = %q, want absent (no token ever in heartbeat)", auth)
	}

	// Minimal valid response: configured interval applies, skew ~0.
	if result.EffectiveDelay != 60*time.Second {
		t.Errorf("EffectiveDelay = %v, want configured 60s (no hint)", result.EffectiveDelay)
	}
	if result.SkewDegraded {
		t.Errorf("SkewDegraded = true, want false (skew %ds)", result.ClockSkewSeconds)
	}
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestHeartbeatHintClamping(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		configured time.Duration
		want       time.Duration
	}{
		{"hint 1 clamps to 30", `{"protocol_version":"1","server_time":%q,"next_heartbeat_seconds":1}`, 60 * time.Second, 30 * time.Second},
		{"hint 0 clamps to 30", `{"protocol_version":"1","server_time":%q,"next_heartbeat_seconds":0}`, 60 * time.Second, 30 * time.Second},
		{"hint 86400 clamps to 300", `{"protocol_version":"1","server_time":%q,"next_heartbeat_seconds":86400}`, 60 * time.Second, 300 * time.Second},
		{"hint 60 passes through", `{"protocol_version":"1","server_time":%q,"next_heartbeat_seconds":60}`, 45 * time.Second, 60 * time.Second},
		{"absent hint uses configured", `{"protocol_version":"1","server_time":%q}`, 45 * time.Second, 45 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca := makeTestCA(t, "pinned CA")
			fx := newHBFixture(t, ca, goodServerCert(t, ca))
			nowText := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
			fx.setBody([]byte(fmt.Sprintf(tc.body, nowText)))
			client, _ := heartbeatClient(t, fx, ca)
			result, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), tc.configured)
			if err != nil {
				t.Fatal(err)
			}
			if result.EffectiveDelay != tc.want {
				t.Errorf("EffectiveDelay = %v, want %v", result.EffectiveDelay, tc.want)
			}
		})
	}
}

func TestHeartbeatResponseHintsRecorded(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	nowText := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	fx.setBody([]byte(fmt.Sprintf(
		`{"protocol_version":"1","server_time":%q,"catalogue_version":9,"jobs_available":true}`, nowText)))
	client, _ := heartbeatClient(t, fx, ca)
	result, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Response.CatalogueVersion == nil || *result.Response.CatalogueVersion != 9 {
		t.Errorf("CatalogueVersion hint = %v, want 9 recorded", result.Response.CatalogueVersion)
	}
	if !result.Response.JobsAvailable {
		t.Error("JobsAvailable = false, want true recorded")
	}
	if result.ClockSkewSeconds < -2 || result.ClockSkewSeconds > 2 {
		t.Errorf("ClockSkewSeconds = %d, want about 0", result.ClockSkewSeconds)
	}
}

func TestHeartbeatServerTimeSkewDegraded(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	skewed := time.Now().Add(time.Hour)
	fx.setResponseTimeFn(func() time.Time { return skewed })
	client, _ := heartbeatClient(t, fx, ca)
	result, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !result.SkewDegraded {
		t.Errorf("SkewDegraded = false, want true beyond 300s (skew %ds)", result.ClockSkewSeconds)
	}
	if result.ClockSkewSeconds < 3000 {
		t.Errorf("ClockSkewSeconds = %d, want about +3600", result.ClockSkewSeconds)
	}
}

func TestStrictHeartbeatResponseDecoding(t *testing.T) {
	valid := `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z"}`
	tests := []struct {
		name string
		body string
	}{
		{"valid minimal", valid},
		{"valid all hints", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","next_heartbeat_seconds":60,"catalogue_version":3,"jobs_available":false}`},
		{"unknown field", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","config_url":"https://example.invalid/x"}`},
		{"duplicate key", `{"protocol_version":"1","protocol_version":"1","server_time":"2026-12-29T10:00:00Z"}`},
		{"trailing data", valid + `{}`},
		{"trailing garbage", valid + `xyz`},
		{"protocol version 2", `{"protocol_version":"2","server_time":"2026-12-29T10:00:00Z"}`},
		{"protocol version number", `{"protocol_version":1,"server_time":"2026-12-29T10:00:00Z"}`},
		{"missing server_time", `{"protocol_version":"1"}`},
		{"null server_time", `{"protocol_version":"1","server_time":null}`},
		{"non-UTC server_time", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00+01:00"}`},
		{"negative hint", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","next_heartbeat_seconds":-5}`},
		{"fractional hint", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","next_heartbeat_seconds":60.5}`},
		{"string hint", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","next_heartbeat_seconds":"60"}`},
		{"null hint", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","next_heartbeat_seconds":null}`},
		{"negative catalogue_version", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","catalogue_version":-1}`},
		{"fractional catalogue_version", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","catalogue_version":1.5}`},
		{"string jobs_available", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","jobs_available":"yes"}`},
		{"malformed json", `{"protocol_version":`},
		{"not an object", `[1,2,3]`},
		{"capabilities claim", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","capabilities":["command.system.info.v1"]}`},
		{"policy claim", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","policy":{"mode":"operate"}}`},
		{"catalogue claim", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","catalogue":{"commands":[]}}`},
		{"empty body", ``},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseHeartbeatResponse([]byte(tc.body))
			isValid := tc.name == "valid minimal" || tc.name == "valid all hints"
			if isValid {
				if err != nil {
					t.Fatalf("valid response rejected: %v (body %s)", err, tc.body)
				}
				return
			}
			if err == nil {
				t.Fatalf("invalid response accepted (body %s)", tc.body)
			}
			if kind, ok := KindOf(err); !ok || kind != KindProtocol {
				t.Fatalf("error kind = %v (typed %v), want protocol violation: %v", kind, ok, err)
			}
		})
	}
}

func TestHeartbeatWrongContentTypeIsProtocolViolation(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	fx.setContentType("text/plain")
	client, _ := heartbeatClient(t, fx, ca)
	_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), 60*time.Second)
	if err == nil {
		t.Fatal("wrong content type accepted")
	}
	if kind, _ := KindOf(err); kind != KindProtocol {
		t.Fatalf("kind = %v, want protocol violation (%v)", kind, err)
	}
	// charset parameter is allowed.
	fx.setContentType("application/json; charset=utf-8")
	if _, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), 60*time.Second); err != nil {
		t.Fatalf("charset=utf-8 response rejected: %v", err)
	}
	// Other parameters are not.
	fx.setContentType("application/json; boundary=x")
	if _, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), 60*time.Second); err == nil {
		t.Fatal("application/json with non-charset parameter accepted")
	} else if kind, _ := KindOf(err); kind != KindProtocol {
		t.Fatalf("kind = %v, want protocol violation", kind)
	}
}

// opAdvProvider adds the phase-3 capability hint to fakeProvider.
type opAdvProvider struct {
	fakeProvider
	advertised bool
}

func (p opAdvProvider) OperatorAuthorisationAdvertised() bool { return p.advertised }

// checksAdvProvider adds the issue #68 opt-in advertisement.
type checksAdvProvider struct {
	fakeProvider
	advertised bool
}

func (p checksAdvProvider) ChecksEventsAdvertised() bool { return p.advertised }

// TestParseHeartbeatEventsV1 pins amended pin A response parsing:
// events_v1 is an optional boolean; absent and false both mean no
// opt-in, any other type is a protocol violation.
func TestParseHeartbeatEventsV1(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
		ok   bool
	}{
		{"absent", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z"}`, false, true},
		{"true", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","events_v1":true}`, true, true},
		{"false", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","events_v1":false}`, false, true},
		{"string", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","events_v1":"yes"}`, false, false},
		{"null", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","events_v1":null}`, false, false},
		{"number", `{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","events_v1":1}`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := parseHeartbeatResponse([]byte(tc.body))
			if !tc.ok {
				if err == nil {
					t.Fatalf("invalid events_v1 accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("valid response rejected: %v", err)
			}
			if resp.EventsV1 != tc.want {
				t.Fatalf("EventsV1 = %v, want %v", resp.EventsV1, tc.want)
			}
		})
	}
}

// TestHeartbeatCapabilityChecksEvents pins the announcement rule:
// checks.v1/events.v1 appear exactly when the provider reports
// the server opt-in, and never otherwise.
func TestHeartbeatCapabilityChecksEvents(t *testing.T) {
	cases := []struct {
		name     string
		provider StatusProvider
		wantCap  bool
	}{
		{"advertised", checksAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: true}, true},
		{"not advertised", checksAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: false}, false},
		{"provider without method", fakeProvider{catalogue: 1}, false},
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
			has := func(want string) bool {
				for _, cap := range caps {
					if cap == want {
						return true
					}
				}
				return false
			}
			if has("checks.v1") != tc.wantCap || has("events.v1") != tc.wantCap {
				t.Fatalf("capabilities = %v, want checks/events present=%v", caps, tc.wantCap)
			}
		})
	}
}

// TestHeartbeatCapabilityOperatorAuthorisation pins the
// capability matrix at the transport layer: the hint string
// operator-authorisation.v1 appears exactly when the provider
// reports advertisement (in production: a non-revoked operator
// anchor provisioned and policy mode operate; that decision is
// proven in the jobs package). Providers without the method
// never advertise it.
func TestHeartbeatCapabilityOperatorAuthorisation(t *testing.T) {
	cases := []struct {
		name     string
		provider StatusProvider
		wantCap  bool
	}{
		{"advertised", opAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: true}, true},
		{"not advertised", opAdvProvider{fakeProvider: fakeProvider{catalogue: 1}, advertised: false}, false},
		{"provider without capability method", fakeProvider{catalogue: 1}, false},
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
			found := false
			for _, c := range caps {
				if c == "operator-authorisation.v1" {
					found = true
				}
			}
			if found != tc.wantCap {
				t.Errorf("capabilities = %v, operator-authorisation.v1 present=%v want %v", caps, found, tc.wantCap)
			}
			names := make([]string, 0, len(caps))
			for _, c := range caps {
				name, _ := c.(string)
				names = append(names, name)
			}
			if !slices.Contains(names, "heartbeat.v1") || !slices.IsSorted(names) {
				t.Errorf("capabilities = %v, want sorted with heartbeat.v1", caps)
			}
		})
	}
}

// TestHeartbeatResponseAnchorFieldRejected pins that a heartbeat
// response carrying operator-anchor-like material is a protocol
// violation (strict unknown-field rejection): anchors are never
// installed from server messages.
func TestHeartbeatResponseAnchorFieldRejected(t *testing.T) {
	body := []byte(`{"protocol_version":"1","server_time":"2026-12-29T10:05:00Z","operator_public_key":"AAAA"}`)
	if _, err := parseHeartbeatResponse(body); err == nil {
		t.Fatal("heartbeat response with operator_public_key accepted, want protocol violation")
	}
}
