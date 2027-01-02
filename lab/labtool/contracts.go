package labtool

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

// Pinned compiled-contract table for the lab catalogue and
// authorisation generators.
//
// Go's internal-package rule forbids this top-level lab/
// package from importing agent/internal/catalogue (the parent
// of internal/ is agent/), so — exactly as the e2e fixtures do
// — the pinned values are transcribed here from the executable
// sources at base commit 6ad584e:
//
//   - agent/internal/catalogue/contracts.go (registry shape,
//     production contract list, service/reboot/process/updates
//     contracts and their parameter schemas/defaults)
//   - agent/internal/catalogue/inventory.go (phase 4A contracts)
//   - agent/internal/catalogue/servicerestart.go (service.restart)
//   - agent/internal/catalogue/checks.go (the nine check types)
//
// The agent itself is the correctness proof: a transcription
// error makes the real sealrun binary refuse the generated
// catalogue as catalogue_invalid (Compiled contracts must match
// exactly), which the labtool smoke run exercises. Ceilings
// here are the compiled caps themselves; the generator never
// declares wider timeouts or outputs.

type contract struct {
	ID              string
	SchemaVersion   int
	Risk            string
	DataSensitivity string
	TimeoutCap      int
	OutputCap       int
	Parameters      string // exact parameter schema JSON
	Defaults        map[string]json.RawMessage
}

func emptySchema() string {
	return `{"type":"object","properties":{},"required":[],"additional_properties":false}`
}

func schemaWith(properties, required string) string {
	return `{"type":"object","properties":{` + properties + `},"required":[` + required + `],"additional_properties":false}`
}

const (
	propServiceName   = `"service_name":{"type":"string","min_length":1,"max_length":128}`
	propLimit         = `"limit":{"type":"integer","minimum":1,"maximum":500}`
	propCursor        = `"cursor":{"type":"string","max_length":512}`
	propIncludeTitles = `"include_titles":{"type":"boolean"}`
)

var labContracts = []contract{
	{ID: "system.info", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "public-machine", TimeoutCap: 30, OutputCap: 16384, Parameters: emptySchema()},
	{ID: "system.resources", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 10, OutputCap: 16384,
		Parameters: schemaWith(`"sample_window_ms":{"type":"integer","minimum":0,"maximum":1000}`, ""),
		Defaults:   map[string]json.RawMessage{"sample_window_ms": json.RawMessage(`250`)}},
	{ID: "storage.volumes", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 10, OutputCap: 65536,
		Parameters: schemaWith(`"include_mount_paths":{"type":"boolean"},"include_network_volumes":{"type":"boolean"},"include_removable_volumes":{"type":"boolean"}`, ""),
		Defaults: map[string]json.RawMessage{
			"include_mount_paths":       json.RawMessage(`false`),
			"include_network_volumes":   json.RawMessage(`false`),
			"include_removable_volumes": json.RawMessage(`false`),
		}},
	{ID: "network.interfaces", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 10, OutputCap: 65536,
		Parameters: schemaWith(`"include_mac_address":{"type":"boolean"},"include_ip_addresses":{"type":"boolean"}`, ""),
		Defaults: map[string]json.RawMessage{
			"include_mac_address":  json.RawMessage(`false`),
			"include_ip_addresses": json.RawMessage(`true`),
		}},
	{ID: "service.list", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 15, OutputCap: 131072,
		Parameters: schemaWith(`"state":{"type":"string","enum":["all","running","stopped","failed","unknown"]},`+propLimit+`,`+propCursor, ""),
		Defaults: map[string]json.RawMessage{
			"state":  json.RawMessage(`"all"`),
			"limit":  json.RawMessage(`100`),
			"cursor": json.RawMessage(`""`),
		}},
	{ID: "service.status", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 10, OutputCap: 16384,
		Parameters: schemaWith(propServiceName, `"service_name"`)},
	{ID: "process.list", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 15, OutputCap: 131072,
		Parameters: schemaWith(propLimit+`,`+propCursor+`,"sort":{"type":"string","enum":["pid","memory_desc","cpu_desc"]},"include_owner":{"type":"boolean"},"include_command_line":{"type":"boolean"}`, ""),
		Defaults: map[string]json.RawMessage{
			"limit":                json.RawMessage(`100`),
			"cursor":               json.RawMessage(`""`),
			"sort":                 json.RawMessage(`"pid"`),
			"include_owner":        json.RawMessage(`false`),
			"include_command_line": json.RawMessage(`false`),
		}},
	{ID: "software.inventory", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 60, OutputCap: 262144,
		Parameters: schemaWith(`"source":{"type":"string","enum":["all","windows_registry","debian","rpm"]},`+propLimit+`,`+propCursor+`,"include_install_paths":{"type":"boolean"}`, ""),
		Defaults: map[string]json.RawMessage{
			"source":                json.RawMessage(`"all"`),
			"limit":                 json.RawMessage(`100`),
			"cursor":                json.RawMessage(`""`),
			"include_install_paths": json.RawMessage(`false`),
		}},
	{ID: "updates.pending", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "operational", TimeoutCap: 60, OutputCap: 262144,
		Parameters: schemaWith(`"category":{"type":"string","enum":["all","security","critical","other"]},`+propLimit+`,`+propCursor+`,`+propIncludeTitles, ""),
		Defaults: map[string]json.RawMessage{
			"category":       json.RawMessage(`"all"`),
			"limit":          json.RawMessage(`100`),
			"cursor":         json.RawMessage(`""`),
			"include_titles": json.RawMessage(`true`),
		}},
	{ID: "security.posture", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 30, OutputCap: 65536,
		Parameters: schemaWith(`"include_product_names":{"type":"boolean"}`, ""),
		Defaults:   map[string]json.RawMessage{"include_product_names": json.RawMessage(`true`)}},
	{ID: "certificates.inventory", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 30, OutputCap: 131072,
		Parameters: schemaWith(`"store":{"type":"string","enum":["machine","trust","system","all"]},"expiring_within_days":{"type":"integer","minimum":0,"maximum":3650},`+propLimit+`,`+propCursor, ""),
		Defaults: map[string]json.RawMessage{
			"store":  json.RawMessage(`"machine"`),
			"limit":  json.RawMessage(`100`),
			"cursor": json.RawMessage(`""`),
		}},
	{ID: "session.list", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 10, OutputCap: 32768,
		Parameters: schemaWith(`"include_identity":{"type":"boolean"}`, ""),
		Defaults:   map[string]json.RawMessage{"include_identity": json.RawMessage(`false`)}},
	{ID: "logs.query", SchemaVersion: 1, Risk: "read-only", DataSensitivity: "sensitive-data", TimeoutCap: 30, OutputCap: 131072,
		Parameters: schemaWith(`"source":{"type":"string","enum":["system","security","application","auth","journal"]},"window_seconds":{"type":"integer","minimum":60,"maximum":86400},"min_level":{"type":"string","enum":["debug","info","warning","error","critical"]},"limit":{"type":"integer","minimum":1,"maximum":200},`+propCursor+`,"include_message":{"type":"boolean"}`, ""),
		Defaults: map[string]json.RawMessage{
			"source":          json.RawMessage(`"system"`),
			"window_seconds":  json.RawMessage(`3600`),
			"min_level":       json.RawMessage(`"warning"`),
			"limit":           json.RawMessage(`100`),
			"cursor":          json.RawMessage(`""`),
			"include_message": json.RawMessage(`false`),
		}},
	{ID: "service.start", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "operational", TimeoutCap: 120, OutputCap: 16384,
		Parameters: schemaWith(propServiceName, `"service_name"`)},
	{ID: "service.stop", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "operational", TimeoutCap: 120, OutputCap: 16384,
		Parameters: schemaWith(propServiceName, `"service_name"`)},
	{ID: "system.reboot", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "operational", TimeoutCap: 30, OutputCap: 16384,
		Parameters: schemaWith(`"delay_seconds":{"type":"integer","minimum":60,"maximum":604800},"reason_code":{"type":"string","enum":["maintenance","updates","operator_request"]}`, ""),
		Defaults: map[string]json.RawMessage{
			"delay_seconds": json.RawMessage(`300`),
			"reason_code":   json.RawMessage(`"operator_request"`),
		}},
	{ID: "system.reboot_cancel", SchemaVersion: 1, Risk: "operate", DataSensitivity: "operational", TimeoutCap: 30, OutputCap: 16384,
		Parameters: schemaWith(`"operation_id":{"type":"string","min_length":1,"max_length":36}`, `"operation_id"`)},
	{ID: "process.terminate", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "sensitive-data", TimeoutCap: 60, OutputCap: 16384,
		Parameters: schemaWith(`"pid":{"type":"integer","minimum":2,"maximum":4194304},"process_name":{"type":"string","min_length":1,"max_length":256},"started_at":{"type":"string","min_length":20,"max_length":20},"session_id":{"type":"integer","minimum":0,"maximum":4294967295},"force":{"type":"boolean"}`, `"pid","process_name","started_at"`),
		Defaults:   map[string]json.RawMessage{"force": json.RawMessage(`false`)}},
	{ID: "updates.install", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "operational", TimeoutCap: 120, OutputCap: 131072,
		Parameters: schemaWith(`"update_ids":{"type":"array","items":{"type":"string","min_length":1,"max_length":256},"min_items":1,"max_items":200},"reboot_policy":{"type":"string","enum":["never","if_required_in_window","schedule_separately"]},"max_duration_minutes":{"type":"integer","minimum":15,"maximum":720}`, `"update_ids"`),
		Defaults: map[string]json.RawMessage{
			"reboot_policy":        json.RawMessage(`"never"`),
			"max_duration_minutes": json.RawMessage(`240`),
		}},
	{ID: "service.restart", SchemaVersion: 1, Risk: "sensitive", DataSensitivity: "operational", TimeoutCap: 120, OutputCap: 16384,
		Parameters: schemaWith(propServiceName, `"service_name"`)},
}

// ContractIDs returns the 20 lab contract IDs, sorted.
func ContractIDs() []string {
	ids := make([]string, 0, len(labContracts))
	for _, c := range labContracts {
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return ids
}

func lookupContract(id string) (contract, bool) {
	for _, c := range labContracts {
		if c.ID == id {
			return c, true
		}
	}
	return contract{}, false
}

// CheckTypes is the pinned nine-type set (catalogue.CheckTypes
// order in agent/internal/catalogue/checks.go).
var CheckTypes = []string{
	"disk_free_percent", "service_state", "certificate_expiry",
	"security_updates_pending_age", "reboot_pending_age",
	"memory_used_percent", "cpu_used_percent", "antivirus_state",
	"server_contact_age",
}

// withDefaults materialises compiled defaults into raw params
// exactly as the merged pipeline does before hashing.
func withDefaults(id string, raw json.RawMessage) json.RawMessage {
	c, ok := lookupContract(id)
	if !ok || len(c.Defaults) == 0 {
		return raw
	}
	fields := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return raw
		}
	}
	for name, value := range c.Defaults {
		if _, present := fields[name]; !present {
			fields[name] = value
		}
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}

// --- canonical effective-parameter digest (mirrors
// agent/internal/operatorauth/canonical.go semantics) ---

// CanonicalParameters returns the pinned canonical
// serialisation of raw: sorted keys, no whitespace, minimal
// string escapes, plain integers only, duplicate keys refused.
func CanonicalParameters(raw json.RawMessage) ([]byte, error) {
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParametersDigest returns the lowercase hex SHA-256 of the
// canonical parameters.
func ParametersDigest(raw json.RawMessage) (string, error) {
	canonical, err := CanonicalParameters(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// decodeStrictJSON decodes exactly one JSON value rejecting
// duplicate object keys at every depth. After the value the
// next token must be EOF: consuming any further token (or
// hitting any error other than EOF) means trailing data
// (mirrors the agent delivery strictObject pattern; a decode
// probe alone would accept trailing garbage that fails to
// decode).
func decodeStrictJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	return value, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("non-string key")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			closeTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if delim, ok := closeTok.(json.Delim); !ok || delim != '}' {
				return nil, fmt.Errorf("unexpected closing delimiter")
			}
			return obj, nil
		case '[':
			var arr []any
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			closeTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if delim, ok := closeTok.(json.Delim); !ok || delim != ']' {
				return nil, fmt.Errorf("unexpected closing delimiter")
			}
			if arr == nil {
				arr = []any{}
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %q", t)
	default:
		return tok, nil
	}
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch value := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if value {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		text := value.String()
		if !isPlainInteger(text) {
			return fmt.Errorf("non-integer number has no canonical form")
		}
		if text == "-0" {
			text = "0"
		}
		buf.WriteString(text)
	case string:
		writeCanonicalString(buf, value)
	case []any:
		buf.WriteByte('[')
		for i, elem := range value {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, key)
			buf.WriteByte(':')
			if err := writeCanonical(buf, value[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, c)
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

func isPlainInteger(text string) bool {
	if text == "" {
		return false
	}
	i := 0
	if text[0] == '-' {
		i++
		if len(text) == 1 {
			return false
		}
	}
	if text[i] == '0' {
		return len(text) == i+1
	}
	if text[i] < '1' || text[i] > '9' {
		return false
	}
	for ; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// IsUUIDv4 reports lowercase hyphenated UUIDv4 shape.
func IsUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// ServiceNameValid mirrors the pinned service-name grammar:
// ^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$ without a ".service"
// suffix (agent/internal/helperipc/helperipc.go).
func ServiceNameValid(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if len(s) > len(".service") && s[len(s)-len(".service"):] == ".service" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if i == 0 {
			if !alnum && c != '_' {
				return false
			}
			continue
		}
		if !alnum && c != '_' && c != '.' && c != '@' && c != '-' {
			return false
		}
	}
	return true
}

// ProcessNameValid mirrors the pinned process allowlist
// grammar ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$
// (agent/internal/helperipc ProcessAllowlistNameValid, used
// by policy sensitive_processes and helper
// allowed_processes).
func ProcessNameValid(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// UpdateCategoryValid reports the three pinned categories.
func UpdateCategoryValid(c string) bool {
	return c == "security" || c == "critical" || c == "other"
}

// Helper operation names (agent/internal/helperipc): the six
// phase-4B long-operation values, restart_service and
// apply_update.
const (
	OpRestartService   = "restart_service"
	OpStartService     = "start_service"
	OpStopService      = "stop_service"
	OpScheduleReboot   = "schedule_reboot"
	OpCancelReboot     = "cancel_reboot"
	OpTerminateProcess = "terminate_process"
	OpInstallUpdates   = "install_updates"
	OpApplyUpdate      = "apply_update"
)
