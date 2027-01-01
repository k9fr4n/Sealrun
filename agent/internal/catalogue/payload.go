// Catalogue payload decoding and semantic validation.
//
// The decoded payload is one strict JSON object with exactly
// format_version (exactly 1 or 2), version (1..2^64-1), issued_at (RFC
// 3339 UTC ending in Z) and commands (0..256 objects). Each command
// declares id, platforms, risk, max_timeout_seconds and a parameter
// schema; format 2 adds schema_version, data_sensitivity and
// max_output_bytes. Any unknown field anywhere — including any execution field such as script,
// command, shell or exec — is rejected by the allowlist: there is no
// blocklist. Failures are catalogue_invalid. issued_at is validated for
// form only and never compared to the local clock in v0.1.
package catalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const maxCommands = 256

// Catalogue is a verified catalogue payload plus its signature context.
type Catalogue struct {
	FormatVersion int
	Version       uint64
	IssuedAt      time.Time
	Commands      []Command
	// Checks is the format 2 checks[] declaration (issue #68);
	// nil for format 1 and for format 2 without the field.
	Checks        []Check
	SignerKeyID   string // keyid of the verified signature
	PayloadSHA256 string // lowercase hex SHA-256 of the exact payload bytes
}

// Command is one declared command in a catalogue.
type Command struct {
	ID                string
	Platforms         []string
	Risk              string
	MaxTimeoutSeconds int
	Parameters        Schema
	// Format 2 fields. A format 1 declaration of a grandfathered
	// command takes them from the registry; for an unknown format 1
	// command they stay zero.
	SchemaVersion   int
	DataSensitivity string
	MaxOutputBytes  int
}

// Lookup returns the declared command with the given id. It performs no
// platform, policy or implementation check (those are later pipeline
// steps). A nil Catalogue returns false, never a panic.
func (c *Catalogue) Lookup(id string) (Command, bool) {
	if c == nil {
		return Command{}, false
	}
	for _, command := range c.Commands {
		if command.ID == id {
			return command, true
		}
	}
	return Command{}, false
}

// payloadSHA256Hex returns the lowercase hex SHA-256 of payload bytes.
func payloadSHA256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// isCommandID reports whether s matches
// ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$ and is at most 64 characters.
func isCommandID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	segments := strings.Split(s, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		if segment[0] < 'a' || segment[0] > 'z' {
			return false
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

// parseIssuedAt validates an RFC 3339 UTC timestamp ending in Z
// (fractional seconds allowed). Offsets such as +01:00 are rejected.
func parseIssuedAt(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, fmt.Errorf("timestamp %q does not end in Z", s)
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("timestamp %q is not RFC 3339: %v", s, err)
	}
	return parsed, nil
}

// decodePayload strictly decodes and semantically validates payload
// bytes. signerKeyID is recorded on the returned catalogue. Any failure
// is catalogue_invalid.
func decodePayload(payload []byte, signerKeyID string) (*Catalogue, error) {
	invalid := func(format string, args ...any) error {
		return rejection.New(rejection.CodeCatalogueInvalid, format, args...)
	}
	if err := scanJSON(payload, maxJSONDepth); err != nil {
		return nil, invalid("payload: %v", err)
	}
	generic, err := decodeGeneric(payload)
	if err != nil {
		return nil, invalid("payload: %v", err)
	}
	if containsNull(generic) {
		return nil, invalid("payload contains null")
	}
	obj, ok := asObject(generic)
	if !ok {
		return nil, invalid("payload is not a JSON object")
	}
	required := keySet("format_version", "version", "issued_at", "commands")
	keys := keySet("format_version", "version", "issued_at", "commands", "checks")
	if err := checkObjectKeys(obj, keys, required); err != nil {
		return nil, invalid("payload: %v", err)
	}
	formatVersion, err := integerValue(obj["format_version"])
	if err != nil {
		return nil, invalid("format_version: %v", err)
	}
	if formatVersion != 1 && formatVersion != 2 {
		return nil, invalid("format_version %d is not supported", formatVersion)
	}
	if formatVersion == 1 {
		if _, present := obj["checks"]; present {
			return nil, invalid("checks requires format_version 2")
		}
	}
	version, err := uint64Value(obj["version"])
	if err != nil {
		return nil, invalid("version: %v", err)
	}
	if version == 0 {
		return nil, invalid("version must be at least 1")
	}
	issuedStr, ok := asString(obj["issued_at"])
	if !ok {
		return nil, invalid("issued_at is not a string")
	}
	issuedAt, err := parseIssuedAt(issuedStr)
	if err != nil {
		return nil, invalid("issued_at: %v", err)
	}
	commandsArr, ok := asArray(obj["commands"])
	if !ok {
		return nil, invalid("commands is not an array")
	}
	if len(commandsArr) > maxCommands {
		return nil, invalid("commands has %d entries, max %d", len(commandsArr), maxCommands)
	}
	commands := make([]Command, 0, len(commandsArr))
	seenIDs := make(map[string]struct{}, len(commandsArr))
	for i, elem := range commandsArr {
		command, err := decodeCommand(elem, int(formatVersion))
		if err != nil {
			return nil, invalid("commands[%d]: %v", i, err)
		}
		if _, dup := seenIDs[command.ID]; dup {
			return nil, invalid("duplicate command id %q", command.ID)
		}
		seenIDs[command.ID] = struct{}{}
		commands = append(commands, command)
	}
	var checks []Check
	if rawChecks, present := obj["checks"]; present {
		decoded, err := decodeChecks(rawChecks)
		if err != nil {
			return nil, invalid("%v", err)
		}
		checks = decoded
	}
	return &Catalogue{
		FormatVersion: int(formatVersion),
		Version:       version,
		IssuedAt:      issuedAt,
		Commands:      commands,
		Checks:        checks,
		SignerKeyID:   signerKeyID,
		PayloadSHA256: payloadSHA256Hex(payload),
	}, nil
}

func decodeCommand(v any, format int) (Command, error) {
	obj, ok := asObject(v)
	if !ok {
		return Command{}, fmt.Errorf("command is not an object")
	}
	keys := keySet("id", "platforms", "risk", "max_timeout_seconds", "parameters")
	if format == 2 {
		keys = keySet("id", "platforms", "risk", "max_timeout_seconds", "parameters",
			"schema_version", "data_sensitivity", "max_output_bytes")
	}
	if err := checkObjectKeys(obj, keys, keys); err != nil {
		return Command{}, err
	}
	id, ok := asString(obj["id"])
	if !ok {
		return Command{}, fmt.Errorf("id is not a string")
	}
	if !isCommandID(id) {
		return Command{}, fmt.Errorf("id %q does not match the command id grammar", id)
	}
	platformsArr, ok := asArray(obj["platforms"])
	if !ok {
		return Command{}, fmt.Errorf("platforms is not an array")
	}
	if len(platformsArr) < 1 || len(platformsArr) > 3 {
		return Command{}, fmt.Errorf("platforms must have 1 to 3 entries, got %d", len(platformsArr))
	}
	platforms := make([]string, 0, len(platformsArr))
	seenPlatforms := make(map[string]struct{}, len(platformsArr))
	for _, elem := range platformsArr {
		platform, ok := asString(elem)
		if !ok {
			return Command{}, fmt.Errorf("platform entry is not a string")
		}
		switch platform {
		case "windows", "linux", "darwin":
		default:
			return Command{}, fmt.Errorf("platform %q is not supported", platform)
		}
		if _, dup := seenPlatforms[platform]; dup {
			return Command{}, fmt.Errorf("platform %q is duplicated", platform)
		}
		seenPlatforms[platform] = struct{}{}
		platforms = append(platforms, platform)
	}
	risk, ok := asString(obj["risk"])
	if !ok {
		return Command{}, fmt.Errorf("risk is not a string")
	}
	if !isRisk(risk) || (format == 1 && risk == RiskOperate) {
		return Command{}, fmt.Errorf("risk %q is not supported", risk)
	}
	timeout, err := integerValue(obj["max_timeout_seconds"])
	if err != nil {
		return Command{}, fmt.Errorf("max_timeout_seconds: %v", err)
	}
	if timeout < 1 || timeout > 3600 {
		return Command{}, fmt.Errorf("max_timeout_seconds %d is outside 1..3600", timeout)
	}
	schema, err := parseSchemaJSON(obj["parameters"])
	if err != nil {
		return Command{}, fmt.Errorf("parameters: %v", err)
	}
	if risk == "sensitive" {
		// Phase 3 pin: a schema that would admit a non-integer
		// number for a sensitive command is rejected at catalogue
		// validation. The "number" property type admits
		// non-integers and has no canonical form for the
		// operator-authorisation parameter digest; sensitive
		// schemas declare string, integer and boolean only.
		for name, prop := range schema.Properties {
			if prop.Type == "number" {
				return Command{}, fmt.Errorf("parameters: sensitive property %q has type number, which admits non-integer values", name)
			}
		}
	}
	command := Command{
		ID:                id,
		Platforms:         platforms,
		Risk:              risk,
		MaxTimeoutSeconds: int(timeout),
		Parameters:        schema,
	}
	contract, known := ProductionContracts().Lookup(id)
	if format == 2 {
		if err := decodeFormat2Fields(obj, &command); err != nil {
			return Command{}, err
		}
	} else if known {
		if err := format1Defaults(&command, contract); err != nil {
			return Command{}, err
		}
	}
	if !ProductionContracts().Consistent(command) {
		return Command{}, fmt.Errorf("command %q declaration diverges from the compiled-in contract", id)
	}
	return command, nil
}

// format1Defaults completes a format 1 declaration from the registry,
// for the two commands that predate format 2 only.
func format1Defaults(command *Command, contract Contract) error {
	if command.ID != "system.info" && command.ID != ServiceRestartCommandID {
		return fmt.Errorf("command %q requires format_version 2", command.ID)
	}
	command.SchemaVersion = contract.SchemaVersion
	command.DataSensitivity = contract.DataSensitivity
	command.MaxOutputBytes = contract.OutputCapBytes
	return nil
}

func decodeFormat2Fields(obj map[string]any, command *Command) error {
	schemaVersion, err := integerValue(obj["schema_version"])
	if err != nil {
		return fmt.Errorf("schema_version: %v", err)
	}
	if schemaVersion < 1 || schemaVersion > maxSchemaVersion {
		return fmt.Errorf("schema_version %d is outside 1..999", schemaVersion)
	}
	sensitivity, ok := asString(obj["data_sensitivity"])
	if !ok || SensitivityRank(sensitivity) == 0 {
		return fmt.Errorf("data_sensitivity is not supported")
	}
	output, err := integerValue(obj["max_output_bytes"])
	if err != nil {
		return fmt.Errorf("max_output_bytes: %v", err)
	}
	if output < minOutputCapBytes || output > maxOutputCapBytes {
		return fmt.Errorf("max_output_bytes %d is outside 1024..524288", output)
	}
	command.SchemaVersion = int(schemaVersion)
	command.DataSensitivity = sensitivity
	command.MaxOutputBytes = int(output)
	return nil
}
