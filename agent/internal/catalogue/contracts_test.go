package catalogue

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const emptyParams = `{"type":"object","properties":{},"required":[],"additional_properties":false}`

const serviceParams = `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":%d}},"required":["service_name"],"additional_properties":false}`

func systemInfoV2() map[string]any {
	return map[string]any{
		"id": "system.info", "schema_version": 1, "risk": "read-only",
		"data_sensitivity": "public-machine", "platforms": []string{"linux", "windows"},
		"max_timeout_seconds": 30, "max_output_bytes": 16384,
		"parameters": json.RawMessage(emptyParams),
	}
}

func serviceRestartV2() map[string]any {
	return map[string]any{
		"id": "service.restart", "schema_version": 1, "risk": "sensitive",
		"data_sensitivity": "operational", "platforms": []string{"linux", "windows"},
		"max_timeout_seconds": 120, "max_output_bytes": 16384,
		"parameters": json.RawMessage(fmt.Sprintf(serviceParams, ServiceRestartServiceNameMaxLength)),
	}
}

func decodeCommands(t *testing.T, format int, commands ...map[string]any) (*Catalogue, error) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"format_version": format, "version": 8, "issued_at": "2026-12-30T09:00:00Z",
		"commands": commands,
	})
	if err != nil {
		t.Fatal(err)
	}
	return decodePayload(raw, "test")
}

func TestProductionContractsExact(t *testing.T) {
	contracts := ProductionContracts()
	if got := contracts.IDs(); !reflect.DeepEqual(got, []string{"certificates.inventory", "logs.query", "network.interfaces", "process.list", "process.terminate", "security.posture", "service.list", "service.restart", "service.start", "service.status", "service.stop", "session.list", "software.inventory", "storage.volumes", "system.info", "system.reboot", "system.reboot_cancel", "system.resources", "updates.install", "updates.pending"}) {
		t.Fatalf("IDs = %v", got)
	}
	for _, tc := range []struct {
		id, risk, data, helper string
		timeout, output, rate  int
	}{
		{"system.info", RiskReadOnly, SensitivityPublicMachine, "", 30, 16384, 10},
		{"service.restart", RiskSensitive, SensitivityOperational, "restart_service", 120, 16384, 60},
		{"system.resources", RiskReadOnly, SensitivityOperational, "", 10, 16384, 10},
		{"storage.volumes", RiskReadOnly, SensitivityOperational, "", 10, 65536, 30},
		{"network.interfaces", RiskReadOnly, SensitivityOperational, "", 10, 65536, 30},
		{"service.list", RiskReadOnly, SensitivityOperational, "", 15, 131072, 30},
		{"service.status", RiskReadOnly, SensitivityOperational, "", 10, 16384, 10},
		{"process.list", RiskReadOnly, SensitivitySensitiveData, "", 15, 131072, 30},
		{"software.inventory", RiskReadOnly, SensitivitySensitiveData, "", 60, 262144, 300},
		{"updates.install", RiskSensitive, SensitivityOperational, "install_updates", 120, 131072, 3600},
		{"updates.pending", RiskReadOnly, SensitivityOperational, "", 60, 262144, 300},
		{"security.posture", RiskReadOnly, SensitivitySensitiveData, "", 30, 65536, 300},
		{"certificates.inventory", RiskReadOnly, SensitivitySensitiveData, "", 30, 131072, 300},
		{"session.list", RiskReadOnly, SensitivitySensitiveData, "", 10, 32768, 30},
		{"logs.query", RiskReadOnly, SensitivitySensitiveData, "", 30, 131072, 30},
		{"service.start", RiskSensitive, SensitivityOperational, "start_service", 120, 16384, 60},
		{"service.stop", RiskSensitive, SensitivityOperational, "stop_service", 120, 16384, 60},
		{"system.reboot", RiskSensitive, SensitivityOperational, "schedule_reboot", 30, 16384, 60},
		{"system.reboot_cancel", RiskOperate, SensitivityOperational, "cancel_reboot", 30, 16384, 10},
		{"process.terminate", RiskSensitive, SensitivitySensitiveData, "terminate_process", 60, 16384, 30},
	} {
		c, ok := contracts.Lookup(tc.id)
		if !ok || c.SchemaVersion != 1 || c.Risk != tc.risk || c.DataSensitivity != tc.data ||
			c.HelperOperation != tc.helper || c.TimeoutCapSeconds != tc.timeout ||
			c.OutputCapBytes != tc.output || c.RateIntervalSeconds != tc.rate ||
			!reflect.DeepEqual(c.Platforms, []string{"linux", "windows"}) {
			t.Errorf("%s = %+v", tc.id, c)
		}
	}
	// Issue #70 pins: families, bursts, and the completed
	// reboot schema with materialised defaults.
	for id, want := range map[string]struct {
		family string
		burst  int
	}{
		"service.start":        {OperationFamilyServiceControl, 1},
		"service.stop":         {OperationFamilyServiceControl, 1},
		"system.reboot":        {OperationFamilySystemReboot, 1},
		"system.reboot_cancel": {"", 5},
		"process.terminate":    {OperationFamilyProcessTerminate, 1},
	} {
		c, ok := contracts.Lookup(id)
		if !ok || c.OperationFamily != want.family || c.RateBurst != want.burst {
			t.Errorf("%s family/burst = %q/%d, want %q/%d", id, c.OperationFamily, c.RateBurst, want.family, want.burst)
		}
	}
	reboot, _ := contracts.Lookup("system.reboot")
	delay := reboot.Parameters.Properties["delay_seconds"]
	reason := reboot.Parameters.Properties["reason_code"]
	if reboot.Parameters.Required == nil || len(reboot.Parameters.Required) != 0 ||
		delay.Type != "integer" || delay.Minimum == nil || *delay.Minimum != 60 ||
		delay.Maximum == nil || *delay.Maximum != 604800 ||
		reason.Type != "string" || len(reason.Enum) != 3 {
		t.Fatalf("system.reboot schema = %+v", reboot.Parameters)
	}
	if got := string(contracts.WithDefaults("system.reboot", json.RawMessage(`{}`))); got != `{"delay_seconds":300,"reason_code":"operator_request"}` {
		t.Errorf("reboot defaults materialise = %s", got)
	}
	if got := string(contracts.WithDefaults("system.reboot", json.RawMessage(`{"delay_seconds":60}`))); got != `{"delay_seconds":60,"reason_code":"operator_request"}` {
		t.Errorf("reboot partial defaults = %s", got)
	}
	// Issue #71 pins: the completed identity schema (pid
	// 2..4194304 required, process_name 1..256 required,
	// started_at exactly 20 required, session_id optional with
	// no default, force defaulting to false).
	term, _ := contracts.Lookup("process.terminate")
	pidProp := term.Parameters.Properties["pid"]
	nameProp := term.Parameters.Properties["process_name"]
	startedProp := term.Parameters.Properties["started_at"]
	sessionProp := term.Parameters.Properties["session_id"]
	forceProp := term.Parameters.Properties["force"]
	if len(term.Parameters.Required) != 3 || pidProp.Type != "integer" ||
		pidProp.Minimum == nil || *pidProp.Minimum != 2 ||
		pidProp.Maximum == nil || *pidProp.Maximum != 4194304 ||
		nameProp.Type != "string" || nameProp.MinLength == nil || *nameProp.MinLength != 1 ||
		nameProp.MaxLength == nil || *nameProp.MaxLength != 256 ||
		startedProp.Type != "string" || startedProp.MinLength == nil || *startedProp.MinLength != 20 ||
		startedProp.MaxLength == nil || *startedProp.MaxLength != 20 ||
		sessionProp.Type != "integer" || sessionProp.Minimum == nil || *sessionProp.Minimum != 0 ||
		sessionProp.Maximum == nil || *sessionProp.Maximum != 4294967295 ||
		forceProp.Type != "boolean" {
		t.Fatalf("process.terminate schema = %+v", term.Parameters)
	}
	if _, hasSessionDefault := term.Defaults["session_id"]; hasSessionDefault {
		t.Fatal("session_id must carry no default (omission is the no-session form)")
	}
	if got := string(term.Defaults["force"]); got != "false" {
		t.Fatalf("force default = %s, want false", got)
	}
	if got := string(contracts.WithDefaults("process.terminate", json.RawMessage(`{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z"}`))); got != `{"force":false,"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z"}` {
		t.Errorf("terminate defaults materialise = %s", got)
	}
	// Format 1 declaring any of the five is invalid (only
	// system.info and service.restart grandfather).
	for _, id := range []string{"service.start", "service.stop", "system.reboot", "system.reboot_cancel", "process.terminate"} {
		c, _ := contracts.Lookup(id)
		if err := format1Defaults(&Command{ID: id}, c); err == nil {
			t.Errorf("format 1 declaration of %s accepted", id)
		}
	}
}

func TestContractsImmutable(t *testing.T) {
	c, _ := ProductionContracts().Lookup("service.restart")
	c.Platforms[0] = "darwin"
	c.Parameters.Required[0] = "other"
	*c.Parameters.Properties["service_name"].MaxLength = 9999
	delete(c.Parameters.Properties, "service_name")
	again, _ := ProductionContracts().Lookup("service.restart")
	if again.Platforms[0] != "linux" || again.Parameters.Required[0] != "service_name" ||
		*again.Parameters.Properties["service_name"].MaxLength != ServiceRestartServiceNameMaxLength {
		t.Errorf("registry mutated through a lookup: %+v", again)
	}
}

func TestContractInvariants(t *testing.T) {
	for name, mutate := range map[string]func(*Contract){
		"id":                    func(c *Contract) { c.ID = "Bad ID" },
		"schema version":        func(c *Contract) { c.SchemaVersion = 0 },
		"risk":                  func(c *Contract) { c.Risk = "admin" },
		"sensitivity":           func(c *Contract) { c.DataSensitivity = "secret" },
		"helper on read-only":   func(c *Contract) { c.HelperOperation = "restart_service" },
		"timeout cap":           func(c *Contract) { c.TimeoutCapSeconds = 3601 },
		"output cap":            func(c *Contract) { c.OutputCapBytes = 524289 },
		"rate interval":         func(c *Contract) { c.RateIntervalSeconds = 0 },
		"no platform":           func(c *Contract) { c.Platforms = nil },
		"darwin":                func(c *Contract) { c.Platforms = []string{"darwin"} },
		"duplicate platform":    func(c *Contract) { c.Platforms = []string{"linux", "linux"} },
		"open schema":           func(c *Contract) { c.Parameters.AdditionalProperties = true },
		"undeclared required":   func(c *Contract) { c.Parameters.Required = []string{"x"} },
		"non object parameters": func(c *Contract) { c.Parameters.Type = "string" },
	} {
		entry, _ := ProductionContracts().Lookup("system.info")
		mutate(&entry)
		if _, err := NewContracts(entry); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	entry, _ := ProductionContracts().Lookup("system.info")
	if _, err := NewContracts(entry, entry); err == nil {
		t.Error("duplicate id accepted")
	}
}

// A gated field needs at least one local condition: a boolean
// opt-in, a sensitivity ceiling, or both. The sensitivity-only
// form is the network.interfaces MAC gate.
func TestGatedFieldValidation(t *testing.T) {
	entry, _ := ProductionContracts().Lookup("storage.volumes")
	entry.GatedFields = []GatedField{{Parameter: "include_mount_paths"}}
	if _, err := NewContracts(entry); err == nil {
		t.Error("gated field without any condition accepted")
	}
	entry.GatedFields = []GatedField{{Parameter: "include_mount_paths", Sensitivity: "secret"}}
	if _, err := NewContracts(entry); err == nil {
		t.Error("gated field with unknown sensitivity accepted")
	}
	entry.GatedFields = []GatedField{{Parameter: "include_mount_paths", Sensitivity: SensitivitySensitiveData}}
	if _, err := NewContracts(entry); err != nil {
		t.Errorf("sensitivity-only gated field refused: %v", err)
	}
	entry.GatedFields = []GatedField{{Parameter: "include_mount_paths", OptIn: "allow_mount_paths", Sensitivity: SensitivitySensitiveData}}
	if _, err := NewContracts(entry); err != nil {
		t.Errorf("opt-in plus sensitivity gated field refused: %v", err)
	}
	mac, ok := ProductionContracts().Lookup(NetworkInterfacesCommandID)
	if !ok || len(mac.GatedFields) != 1 || mac.GatedFields[0].Parameter != "include_mac_address" ||
		mac.GatedFields[0].OptIn != "" || mac.GatedFields[0].Sensitivity != SensitivitySensitiveData {
		t.Errorf("MAC gate = %+v, want sensitivity-only on include_mac_address", mac.GatedFields)
	}
	proc, ok := ProductionContracts().Lookup(ProcessListCommandID)
	if !ok || proc.DataSensitivity != SensitivitySensitiveData || len(proc.GatedFields) != 2 ||
		proc.GatedFields[0].Parameter != "include_owner" || proc.GatedFields[0].OptIn != "allow_process_owner" ||
		proc.GatedFields[1].Parameter != "include_command_line" || proc.GatedFields[1].OptIn != "allow_process_command_line" {
		t.Errorf("process gates = %+v, want the two pinned owner/command-line opt-ins", proc.GatedFields)
	}
	sw, ok := ProductionContracts().Lookup(SoftwareInventoryCommandID)
	if !ok || sw.DataSensitivity != SensitivitySensitiveData || len(sw.GatedFields) != 1 ||
		sw.GatedFields[0].Parameter != "include_install_paths" || sw.GatedFields[0].OptIn != "allow_install_paths" {
		t.Errorf("software gates = %+v, want the pinned install-paths opt-in", sw.GatedFields)
	}
	upd, ok := ProductionContracts().Lookup(UpdatesPendingCommandID)
	if !ok || upd.DataSensitivity != SensitivityOperational || len(upd.GatedFields) != 0 {
		t.Errorf("updates contract = %+v, want operational with no gated fields", upd)
	}
	posture, ok := ProductionContracts().Lookup(SecurityPostureCommandID)
	if !ok || posture.DataSensitivity != SensitivitySensitiveData || len(posture.GatedFields) != 0 {
		t.Errorf("posture contract = %+v, want sensitive-data with no gated fields", posture)
	}
	certs, ok := ProductionContracts().Lookup(CertificatesInventoryCommandID)
	if !ok || certs.DataSensitivity != SensitivitySensitiveData || len(certs.GatedFields) != 0 {
		t.Errorf("certificates contract = %+v, want sensitive-data with no gated fields", certs)
	}
	logs, ok := ProductionContracts().Lookup(LogsQueryCommandID)
	if !ok || logs.DataSensitivity != SensitivitySensitiveData || len(logs.GatedFields) != 1 ||
		logs.GatedFields[0].Parameter != "include_message" || logs.GatedFields[0].OptIn != "allow_log_messages" ||
		logs.GatedFields[0].Sensitivity != SensitivitySensitiveData {
		t.Errorf("logs gates = %+v, want the pinned double opt-in on include_message", logs.GatedFields)
	}
	sessions, ok := ProductionContracts().Lookup(SessionListCommandID)
	if !ok || sessions.DataSensitivity != SensitivitySensitiveData || len(sessions.GatedFields) != 1 ||
		sessions.GatedFields[0].Parameter != "include_identity" || sessions.GatedFields[0].OptIn != "allow_session_identity" {
		t.Errorf("session gates = %+v, want the pinned session-identity opt-in", sessions.GatedFields)
	}
}

func TestCatalogueFormat2(t *testing.T) {
	cat, err := decodeCommands(t, 2, systemInfoV2(), serviceRestartV2())
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := cat.Lookup("system.info"); !ok || c.MaxOutputBytes != 16384 || c.DataSensitivity != "public-machine" {
		t.Errorf("system.info = %+v", c)
	}
	tighter := systemInfoV2()
	tighter["platforms"] = []string{"linux"}
	tighter["max_timeout_seconds"] = 5
	tighter["max_output_bytes"] = 1024
	if _, err := decodeCommands(t, 2, tighter); err != nil {
		t.Errorf("tighter declaration refused: %v", err)
	}
	unknown := systemInfoV2()
	unknown["id"], unknown["risk"], unknown["platforms"] = "evil.exec", "operate", []string{"darwin"}
	if _, err := decodeCommands(t, 2, unknown); err != nil {
		t.Errorf("unknown command not inert: %v", err)
	}
}

func TestCatalogueFormat2Widening(t *testing.T) {
	for name, tc := range map[string]struct {
		base  func() map[string]any
		field string
		value any
	}{
		"schema version": {systemInfoV2, "schema_version", 2},
		"risk raised":    {systemInfoV2, "risk", "operate"},
		"risk lowered":   {serviceRestartV2, "risk", "operate"},
		"sensitivity":    {serviceRestartV2, "data_sensitivity", "public-machine"},
		"platform":       {systemInfoV2, "platforms", []string{"linux", "darwin"}},
		"timeout":        {systemInfoV2, "max_timeout_seconds", 31},
		"output":         {systemInfoV2, "max_output_bytes", 16385},
		"parameters":     {serviceRestartV2, "parameters", json.RawMessage(fmt.Sprintf(serviceParams, ServiceRestartServiceNameMaxLength+1))},
		"missing field":  {systemInfoV2, "max_output_bytes", nil},
		"execution key":  {systemInfoV2, "argv", []string{"x"}},
	} {
		command := tc.base()
		if tc.value == nil {
			delete(command, tc.field)
		} else {
			command[tc.field] = tc.value
		}
		if _, err := decodeCommands(t, 2, command); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := decodeCommands(t, 3, systemInfoV2()); err == nil {
		t.Error("format_version 3 accepted")
	}
}

func TestCatalogueFormat1Defaults(t *testing.T) {
	old := func(command map[string]any) map[string]any {
		delete(command, "schema_version")
		delete(command, "data_sensitivity")
		delete(command, "max_output_bytes")
		return command
	}
	cat, err := decodeCommands(t, 1, old(systemInfoV2()), old(serviceRestartV2()))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cat.Lookup("service.restart")
	if c.SchemaVersion != 1 || c.DataSensitivity != "operational" || c.MaxOutputBytes != 16384 {
		t.Errorf("defaults = %+v", c)
	}
	operate := old(systemInfoV2())
	operate["id"], operate["risk"] = "other.command", "operate"
	if _, err := decodeCommands(t, 1, operate); err == nil || !strings.Contains(err.Error(), "risk") {
		t.Errorf("format 1 operate risk: %v", err)
	}
}

func TestFormat1OnlyGrandfathersTwoCommands(t *testing.T) {
	contract, _ := ProductionContracts().Lookup("system.info")
	if err := format1Defaults(&Command{ID: "system.resources"}, contract); err == nil {
		t.Error("format 1 declaration of a newer command accepted")
	}
}

func TestWithDefaults(t *testing.T) {
	entry, _ := ProductionContracts().Lookup("system.info")
	entry.ID = "test.list"
	entry.Parameters.Properties = map[string]Property{"limit": {Type: "integer"}}
	entry.Defaults = map[string]json.RawMessage{"limit": json.RawMessage(`100`)}
	contracts, err := NewContracts(entry)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		`{}`: `{"limit":100}`, ``: `{"limit":100}`, `{ "limit": 100 }`: `{"limit":100}`,
		`{"limit":5}`: `{"limit":5}`, `[1]`: `[1]`, `null`: `null`,
	} {
		if got := string(contracts.WithDefaults("test.list", json.RawMessage(raw))); got != want {
			t.Errorf("WithDefaults(%q) = %s, want %s", raw, got, want)
		}
	}
	entry.Defaults = map[string]json.RawMessage{"limit": json.RawMessage(`"x"`)}
	if _, err := NewContracts(entry); err == nil {
		t.Error("ill-typed default accepted")
	}
}

// TestReadOnlyExfiltrationBoundSustainedRefill pins the
// worst-case read-only data volume a hostile job-signing
// server can pull through the compiled contracts. The
// limiter is a token bucket (agent/internal/ratelimit):
// capacity RateBurst, one token refilled per
// RateIntervalSeconds, so the sustained executions per
// hour per command are burst + 3600/interval. The sums
// below are over the production read-only contracts at
// their registry output caps. The shared sliding-hour
// read-only cap (policy default and maximum: 120
// executions/hour across all read-only commands, applied
// in jobs admitRate) tightens the total further; the
// greedy fill caps-descending under that cap is the
// achievable ceiling under the default policy.
func TestReadOnlyExfiltrationBoundSustainedRefill(t *testing.T) {
	contracts := ProductionContracts()
	const sharedHourlyCap = 120
	var (
		total       int
		readOnly    int
		slotCaps    []int
		logsPerHour int
	)
	for _, id := range contracts.IDs() {
		c, ok := contracts.Lookup(id)
		if !ok || c.Risk != RiskReadOnly {
			continue
		}
		readOnly++
		executions := c.RateBurst + 3600/c.RateIntervalSeconds
		perHour := executions * c.OutputCapBytes
		total += perHour
		if id == LogsQueryCommandID {
			logsPerHour = perHour
		}
		for range executions {
			slotCaps = append(slotCaps, c.OutputCapBytes)
		}
	}
	if readOnly != 13 {
		t.Fatalf("read-only contracts = %d, want 13", readOnly)
	}
	if logsPerHour != 16384000 {
		t.Errorf("logs.query sustained bound = %d, want 16384000 (125 x 131072)", logsPerHour)
	}
	if total != 99827712 {
		t.Errorf("per-command sustained sum = %d, want 99827712", total)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(slotCaps)))
	shared := 0
	for i := 0; i < sharedHourlyCap && i < len(slotCaps); i++ {
		shared += slotCaps[i]
	}
	if shared != 20185088 {
		t.Errorf("shared-hourly-cap bound = %d, want 20185088 (120 executions, largest caps first)", shared)
	}
}
