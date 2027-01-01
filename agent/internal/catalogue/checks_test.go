package catalogue

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func checksPayload(format int, checks string) string {
	if checks == "" {
		return fmt.Sprintf(`{"format_version":%d,"version":7,"issued_at":"2026-12-30T18:00:00Z","commands":[]}`, format)
	}
	return fmt.Sprintf(`{"format_version":%d,"version":7,"issued_at":"2026-12-30T18:00:00Z","commands":[],"checks":%s}`, format, checks)
}

func decodeChecksPayload(t *testing.T, payload string) *Catalogue {
	t.Helper()
	cat, err := decodePayload([]byte(payload), "testkey")
	if err != nil {
		t.Fatalf("decodePayload: %v", err)
	}
	return cat
}

func TestChecksValidCountsAndDefaults(t *testing.T) {
	if cat := decodeChecksPayload(t, checksPayload(2, "")); len(cat.Checks) != 0 {
		t.Fatalf("absent checks: %d entries", len(cat.Checks))
	}
	if cat := decodeChecksPayload(t, checksPayload(2, "[]")); len(cat.Checks) != 0 {
		t.Fatalf("empty checks: %d entries", len(cat.Checks))
	}
	cat := decodeChecksPayload(t, checksPayload(2,
		`[{"id":"disk-system-low","type":"disk_free_percent","severity":"warning","params":{"volume_id":"abc123"}}]`))
	if len(cat.Checks) != 1 {
		t.Fatalf("one check: %d entries", len(cat.Checks))
	}
	got := cat.Checks[0]
	if !got.Enabled || got.IntervalSeconds != 300 || got.FailureThreshold != 2 || got.RecoveryThreshold != 1 {
		t.Fatalf("defaults not applied: %+v", got)
	}
	var params map[string]any
	if err := json.Unmarshal(got.Params, &params); err != nil {
		t.Fatal(err)
	}
	if params["threshold_basis_points"] != float64(1000) || params["clear_basis_points"] != float64(1200) {
		t.Fatalf("disk defaults: %v", params)
	}
	// 64 entries accepted.
	entries := make([]string, 64)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"id":"c%d","type":"reboot_pending_age","severity":"info"}`, i)
	}
	cat = decodeChecksPayload(t, checksPayload(2, "["+strings.Join(entries, ",")+"]"))
	if len(cat.Checks) != 64 {
		t.Fatalf("64 checks: %d entries", len(cat.Checks))
	}
}

func TestChecksDefaultsHashStable(t *testing.T) {
	omitted := decodeChecksPayload(t, checksPayload(2,
		`[{"id":"mem","type":"memory_used_percent","severity":"critical"}]`)).Checks[0]
	explicit := decodeChecksPayload(t, checksPayload(2,
		`[{"id":"mem","type":"memory_used_percent","enabled":true,"severity":"critical","interval_seconds":300,"failure_threshold":2,"recovery_threshold":1,"params":{"threshold_basis_points":9000,"clear_basis_points":8500}}]`)).Checks[0]
	if omitted.DefinitionHash() != explicit.DefinitionHash() {
		t.Fatalf("hash differs omitted %s explicit %s", omitted.DefinitionHash(), explicit.DefinitionHash())
	}
}

func TestChecksRejected(t *testing.T) {
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`{"id":"c%d","type":"reboot_pending_age","severity":"info"}`, i)
	}
	cases := map[string]string{
		"65 entries":         "[" + strings.Join(tooMany, ",") + "]",
		"duplicate id":       `[{"id":"a","type":"reboot_pending_age","severity":"info"},{"id":"a","type":"reboot_pending_age","severity":"info"}]`,
		"bad id grammar":     `[{"id":"1Bad","type":"reboot_pending_age","severity":"info"}]`,
		"id too long":        `[{"id":"` + strings.Repeat("a", 65) + `","type":"reboot_pending_age","severity":"info"}]`,
		"unknown type":       `[{"id":"a","type":"shell","severity":"info"}]`,
		"unknown field":      `[{"id":"a","type":"reboot_pending_age","severity":"info","script":"x"}]`,
		"unknown param":      `[{"id":"a","type":"reboot_pending_age","severity":"info","params":{"command":"x"}}]`,
		"missing severity":   `[{"id":"a","type":"reboot_pending_age"}]`,
		"severity enum":      `[{"id":"a","type":"reboot_pending_age","severity":"high"}]`,
		"interval low":       `[{"id":"a","type":"reboot_pending_age","severity":"info","interval_seconds":59}]`,
		"interval high":      `[{"id":"a","type":"reboot_pending_age","severity":"info","interval_seconds":86401}]`,
		"interval float":     `[{"id":"a","type":"reboot_pending_age","severity":"info","interval_seconds":300.5}]`,
		"failure thresh":     `[{"id":"a","type":"reboot_pending_age","severity":"info","failure_threshold":0}]`,
		"recovery thresh":    `[{"id":"a","type":"reboot_pending_age","severity":"info","recovery_threshold":11}]`,
		"enabled not bool":   `[{"id":"a","type":"reboot_pending_age","severity":"info","enabled":"yes"}]`,
		"params not object":  `[{"id":"a","type":"reboot_pending_age","severity":"info","params":[]}]`,
		"disk system":        `[{"id":"a","type":"disk_free_percent","severity":"info","params":{"volume_id":"system"}}]`,
		"disk no volume":     `[{"id":"a","type":"disk_free_percent","severity":"info"}]`,
		"disk bad volume":    `[{"id":"a","type":"disk_free_percent","severity":"info","params":{"volume_id":"C:\\\\"}}]`,
		"disk thresh low":    `[{"id":"a","type":"disk_free_percent","severity":"info","params":{"volume_id":"v1","threshold_basis_points":49}}]`,
		"disk clear equal":   `[{"id":"a","type":"disk_free_percent","severity":"info","params":{"volume_id":"v1","threshold_basis_points":1000,"clear_basis_points":1000}}]`,
		"service no name":    `[{"id":"a","type":"service_state","severity":"info"}]`,
		"service bad name":   `[{"id":"a","type":"service_state","severity":"info","params":{"service_name":"-bad"}}]`,
		"service suffix":     `[{"id":"a","type":"service_state","severity":"info","params":{"service_name":"sshd.service"}}]`,
		"service expected":   `[{"id":"a","type":"service_state","severity":"info","params":{"service_name":"sshd","expected_state":"paused"}}]`,
		"cert store alias":   `[{"id":"a","type":"certificate_expiry","severity":"info","params":{"store":"system_machine"}}]`,
		"cert fingerprint":   `[{"id":"a","type":"certificate_expiry","severity":"info","params":{"fingerprint_sha256":"AB12"}}]`,
		"cert null fp":       `[{"id":"a","type":"certificate_expiry","severity":"info","params":{"fingerprint_sha256":null}}]`,
		"cert warn range":    `[{"id":"a","type":"certificate_expiry","severity":"info","params":{"warn_days":366}}]`,
		"updates any":        `[{"id":"a","type":"security_updates_pending_age","severity":"info","params":{"category":"any"}}]`,
		"updates age range":  `[{"id":"a","type":"security_updates_pending_age","severity":"info","params":{"min_age_days":91}}]`,
		"reboot hours":       `[{"id":"a","type":"reboot_pending_age","severity":"info","params":{"min_age_hours":0}}]`,
		"memory clear side":  `[{"id":"a","type":"memory_used_percent","severity":"info","params":{"threshold_basis_points":9000,"clear_basis_points":9500}}]`,
		"cpu thresh range":   `[{"id":"a","type":"cpu_used_percent","severity":"info","params":{"threshold_basis_points":10001}}]`,
		"antivirus realtime": `[{"id":"a","type":"antivirus_state","severity":"info","params":{"require_realtime":"yes"}}]`,
		"contact minutes":    `[{"id":"a","type":"server_contact_age","severity":"info","params":{"max_age_minutes":59}}]`,
		"checks not array":   `{"id":"a"}`,
	}
	for name, checks := range cases {
		if _, err := decodePayload([]byte(checksPayload(2, checks)), "testkey"); err == nil {
			t.Errorf("%s: accepted, want rejection", name)
		}
	}
	// Format 1 declares no checks: the field itself is rejected.
	if _, err := decodePayload([]byte(checksPayload(1,
		`[{"id":"a","type":"reboot_pending_age","severity":"info"}]`)), "testkey"); err == nil {
		t.Errorf("format 1 with checks: accepted, want rejection")
	}
	// Unknown top-level field still rejected.
	bad := `{"format_version":2,"version":7,"issued_at":"2026-12-30T18:00:00Z","commands":[],"bogus":1}`
	if _, err := decodePayload([]byte(bad), "testkey"); err == nil {
		t.Errorf("unknown top-level field: accepted, want rejection")
	}
}

func TestChecksPerTypeDefaults(t *testing.T) {
	cat := decodeChecksPayload(t, checksPayload(2, `[
		{"id":"svc","type":"service_state","severity":"warning","params":{"service_name":"sshd"}},
		{"id":"cert","type":"certificate_expiry","severity":"critical"},
		{"id":"upd","type":"security_updates_pending_age","severity":"info"},
		{"id":"cpu","type":"cpu_used_percent","severity":"info"}
	]`))
	var params map[string]any
	get := func(idx int) map[string]any {
		t.Helper()
		params = nil
		if err := json.Unmarshal(cat.Checks[idx].Params, &params); err != nil {
			t.Fatal(err)
		}
		return params
	}
	if p := get(0); p["expected_state"] != "running" {
		t.Fatalf("service defaults: %v", p)
	}
	if p := get(1); p["store"] != "system" || p["warn_days"] != float64(30) {
		t.Fatalf("cert defaults: %v", p)
	}
	if p := get(2); p["category"] != "security" || p["min_age_days"] != float64(7) {
		t.Fatalf("updates defaults: %v", p)
	}
	if p := get(3); p["clear_basis_points"] != float64(8000) {
		t.Fatalf("cpu defaults: %v", p)
	}
}

func FuzzCatalogueChecksDecode(f *testing.F) {
	f.Add([]byte(checksPayload(2, `[{"id":"a","type":"reboot_pending_age","severity":"info"}]`)))
	f.Add([]byte(checksPayload(2, `[{"id":"a","type":"disk_free_percent","severity":"info","params":{"volume_id":"v1","threshold_basis_points":1000}}]`)))
	f.Add([]byte(`{"format_version":2}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, payload []byte) {
		_, _ = decodePayload(payload, "testkey")
	})
}
