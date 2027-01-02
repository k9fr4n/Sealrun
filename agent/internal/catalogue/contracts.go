// The compiled-in command registry: the single source of truth for
// which commands exist and the hard limits no catalogue, policy or job
// may exceed. A catalogue can only declare and restrict these entries;
// it can neither create a command nor widen one.
package catalogue

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
)

// Action risk levels.
const (
	RiskReadOnly  = "read-only"
	RiskOperate   = "operate"
	RiskSensitive = "sensitive"
)

// Data sensitivity levels, in ascending order.
const (
	SensitivityPublicMachine = "public-machine"
	SensitivityOperational   = "operational"
	SensitivitySensitiveData = "sensitive-data"
)

// Operation families (phase 4B): a non-empty family marks a long
// operation admitted through the operation contract. The empty
// value means no operation (the JSON null of the specification).
const (
	OperationFamilyServiceControl   = "service_control"
	OperationFamilySystemReboot     = "system_reboot"
	OperationFamilyProcessTerminate = "process_terminate"
	OperationFamilyUpdatesInstall   = "updates_install"
)

// RebootCancelCommandID is the single operate command with a
// helper operation (phase 4B pinned exception): it cancels an
// already-authorised scheduled reboot and admits no operation
// of its own.
const (
	RebootCancelCommandID       = "system.reboot_cancel"
	RebootCancelHelperOperation = "cancel_reboot"
)

const (
	maxSchemaVersion    = 999
	minOutputCapBytes   = 1024
	maxOutputCapBytes   = 524288
	maxDeclaredTimeout  = 3600
	maxRateIntervalSecs = 3600
)

// ManagedMaxOutputBytes is the managed-mode ceiling on serialised data.
const ManagedMaxOutputBytes = maxOutputCapBytes

// SensitivityRank orders the data sensitivity levels, starting at 1.
// An unknown level returns 0.
func SensitivityRank(level string) int {
	switch level {
	case SensitivityPublicMachine:
		return 1
	case SensitivityOperational:
		return 2
	case SensitivitySensitiveData:
		return 3
	}
	return 0
}

func isRisk(s string) bool {
	return s == RiskReadOnly || s == RiskOperate || s == RiskSensitive
}

func isOperationFamily(s string) bool {
	switch s {
	case OperationFamilyServiceControl, OperationFamilySystemReboot,
		OperationFamilyProcessTerminate, OperationFamilyUpdatesInstall:
		return true
	}
	return false
}

// isRebootCancelException reports whether c is the single
// pinned operate-with-helper exception (system.reboot_cancel).
func isRebootCancelException(c Contract) bool {
	return c.ID == RebootCancelCommandID && c.Risk == RiskOperate &&
		c.HelperOperation == RebootCancelHelperOperation
}

// Contract is the compiled-in metadata of one command.
type Contract struct {
	ID                  string
	SchemaVersion       int
	Risk                string
	DataSensitivity     string
	Platforms           []string
	HelperOperation     string // empty means none
	TimeoutCapSeconds   int
	OutputCapBytes      int
	RateIntervalSeconds int
	// OperationFamily is "" (no operation) or one of the four
	// closed long-operation families. RateBurst is the token
	// bucket capacity for the command: exactly 1 for every
	// sensitive command, exactly 5 for read-only and operate
	// commands (phase 4B tightening; no catalogue, policy or
	// job can raise it).
	OperationFamily string
	RateBurst       int
	Parameters      Schema
	GatedFields     []GatedField
	// Defaults are the pinned values of omitted optional parameters.
	// They are applied before hashing, so omitting a default and
	// spelling it out are the same authorisation and audit hash.
	Defaults map[string]json.RawMessage
}

// GatedField ties a boolean parameter that requests a sensitive field
// to the local policy conditions it needs: a boolean opt-in, a data
// sensitivity ceiling, or both. At least one of OptIn and Sensitivity
// must be set. Sensitivity, when set, is the level of the field
// itself, above that of its command.
type GatedField struct {
	Parameter   string
	OptIn       string
	Sensitivity string
}

// Contracts is an immutable set of command contracts.
type Contracts struct {
	byID map[string]Contract
}

// NewContracts validates entries and returns the set. Any invalid entry
// fails the whole set: there is no partially usable registry.
func NewContracts(entries ...Contract) (*Contracts, error) {
	byID := make(map[string]Contract, len(entries))
	for _, entry := range entries {
		if err := validateContract(entry); err != nil {
			return nil, fmt.Errorf("command contract %q: %w", entry.ID, err)
		}
		if _, dup := byID[entry.ID]; dup {
			return nil, fmt.Errorf("command contract %q is duplicated", entry.ID)
		}
		byID[entry.ID] = cloneContract(entry)
	}
	return &Contracts{byID: byID}, nil
}

func validateContract(c Contract) error {
	switch {
	case !isCommandID(c.ID):
		return fmt.Errorf("invalid id")
	case c.SchemaVersion < 1 || c.SchemaVersion > maxSchemaVersion:
		return fmt.Errorf("schema_version out of bounds")
	case !isRisk(c.Risk):
		return fmt.Errorf("invalid risk")
	case SensitivityRank(c.DataSensitivity) == 0:
		return fmt.Errorf("invalid data_sensitivity")
	case c.HelperOperation != "" && c.Risk != RiskSensitive && !isRebootCancelException(c):
		return fmt.Errorf("helper_operation requires risk sensitive")
	case c.OperationFamily != "" && !isOperationFamily(c.OperationFamily):
		return fmt.Errorf("invalid operation_family")
	case c.OperationFamily != "" && (c.Risk != RiskSensitive || c.HelperOperation == ""):
		return fmt.Errorf("operation_family requires risk sensitive with a helper operation")
	case c.RateBurst < 1 || c.RateBurst > 5:
		return fmt.Errorf("rate_burst out of bounds")
	case c.Risk == RiskSensitive && c.RateBurst != 1:
		return fmt.Errorf("rate_burst must be 1 for sensitive commands")
	case c.Risk != RiskSensitive && c.RateBurst != 5:
		return fmt.Errorf("rate_burst must be 5 for non-sensitive commands")
	case c.TimeoutCapSeconds < 1 || c.TimeoutCapSeconds > maxDeclaredTimeout:
		return fmt.Errorf("timeout cap out of bounds")
	case c.OutputCapBytes < minOutputCapBytes || c.OutputCapBytes > maxOutputCapBytes:
		return fmt.Errorf("output cap out of bounds")
	case c.RateIntervalSeconds < 1 || c.RateIntervalSeconds > maxRateIntervalSecs:
		return fmt.Errorf("rate interval out of bounds")
	}
	if isRebootCancelException(c) && c.OperationFamily != "" {
		return fmt.Errorf("reboot cancel exception admits no operation")
	}
	if len(c.Platforms) == 0 {
		return fmt.Errorf("platforms is empty")
	}
	for i, platform := range c.Platforms {
		if platform != "linux" && platform != "windows" {
			return fmt.Errorf("unsupported platform")
		}
		if slices.Contains(c.Platforms[:i], platform) {
			return fmt.Errorf("duplicate platform")
		}
	}
	if c.Parameters.Type != "object" || c.Parameters.AdditionalProperties {
		return fmt.Errorf("parameters must be a closed object schema")
	}
	for name := range c.Parameters.Properties {
		if !isPropertyName(name) {
			return fmt.Errorf("invalid property name")
		}
	}
	for _, name := range c.Parameters.Required {
		if _, ok := c.Parameters.Properties[name]; !ok {
			return fmt.Errorf("required property is not declared")
		}
	}
	for _, gate := range c.GatedFields {
		if c.Parameters.Properties[gate.Parameter].Type != "boolean" ||
			(gate.OptIn == "" && gate.Sensitivity == "") ||
			(gate.Sensitivity != "" && SensitivityRank(gate.Sensitivity) == 0) {
			return fmt.Errorf("invalid gated field")
		}
	}
	for name, value := range c.Defaults {
		if _, ok := c.Parameters.Properties[name]; !ok || slices.Contains(c.Parameters.Required, name) {
			return fmt.Errorf("default of an undeclared or required property")
		}
		one := c.Parameters
		one.Required = []string{}
		raw, err := json.Marshal(map[string]json.RawMessage{name: value})
		if err != nil || ValidateParameters(one, raw) != nil {
			return fmt.Errorf("default does not satisfy its property")
		}
	}
	return validateSchema(c.Parameters)
}

// Lookup returns a copy of the contract registered under id.
func (c *Contracts) Lookup(id string) (Contract, bool) {
	if c == nil {
		return Contract{}, false
	}
	entry, ok := c.byID[id]
	if !ok {
		return Contract{}, false
	}
	return cloneContract(entry), true
}

// WithDefaults returns the effective parameters of a job for id. raw is
// returned unchanged when the command has no defaults or raw is not an
// object.
func (c *Contracts) WithDefaults(id string, raw json.RawMessage) json.RawMessage {
	contract, ok := c.Lookup(id)
	if !ok || len(contract.Defaults) == 0 {
		return raw
	}
	fields := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return raw
		}
	}
	for name, value := range contract.Defaults {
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

// IDs returns the registered command IDs, sorted.
func (c *Contracts) IDs() []string {
	if c == nil {
		return nil
	}
	ids := make([]string, 0, len(c.byID))
	for id := range c.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Consistent reports whether a catalogue declaration stays within the
// compiled contract. A command with no contract is inert and returns
// true: it is refused at execution instead.
func (c *Contracts) Consistent(cmd Command) bool {
	contract, ok := c.Lookup(cmd.ID)
	if !ok {
		return true
	}
	if cmd.SchemaVersion != contract.SchemaVersion ||
		cmd.Risk != contract.Risk ||
		cmd.DataSensitivity != contract.DataSensitivity {
		return false
	}
	if len(cmd.Platforms) == 0 {
		return false
	}
	for i, platform := range cmd.Platforms {
		if !slices.Contains(contract.Platforms, platform) || slices.Contains(cmd.Platforms[:i], platform) {
			return false
		}
	}
	if cmd.MaxTimeoutSeconds < 1 || cmd.MaxTimeoutSeconds > contract.TimeoutCapSeconds {
		return false
	}
	if cmd.MaxOutputBytes < minOutputCapBytes || cmd.MaxOutputBytes > contract.OutputCapBytes {
		return false
	}
	return schemaEqual(cmd.Parameters, contract.Parameters)
}

func schemaEqual(a, b Schema) bool {
	if a.Type != b.Type || a.AdditionalProperties != b.AdditionalProperties ||
		len(a.Properties) != len(b.Properties) || len(a.Required) != len(b.Required) {
		return false
	}
	for _, name := range a.Required {
		if !slices.Contains(b.Required, name) {
			return false
		}
	}
	for name, prop := range a.Properties {
		other, ok := b.Properties[name]
		if !ok || !reflect.DeepEqual(prop, other) {
			return false
		}
	}
	return true
}

func cloneContract(c Contract) Contract {
	c.Platforms = slices.Clone(c.Platforms)
	c.GatedFields = slices.Clone(c.GatedFields)
	if c.Defaults != nil {
		defaults := make(map[string]json.RawMessage, len(c.Defaults))
		for name, value := range c.Defaults {
			defaults[name] = slices.Clone(value)
		}
		c.Defaults = defaults
	}
	c.Parameters = cloneSchema(c.Parameters)
	return c
}

func cloneSchema(s Schema) Schema {
	out := s
	out.Required = append([]string{}, s.Required...)
	out.Properties = make(map[string]Property, len(s.Properties))
	for name, prop := range s.Properties {
		out.Properties[name] = cloneProperty(prop)
	}
	return out
}

func cloneProperty(prop Property) Property {
	if prop.Enum != nil {
		enum := make([]json.RawMessage, len(prop.Enum))
		for i, raw := range prop.Enum {
			enum[i] = slices.Clone(raw)
		}
		prop.Enum = enum
	}
	prop.Minimum = clonePointer(prop.Minimum)
	prop.Maximum = clonePointer(prop.Maximum)
	prop.MinLength = clonePointer(prop.MinLength)
	prop.MaxLength = clonePointer(prop.MaxLength)
	prop.MinItems = clonePointer(prop.MinItems)
	prop.MaxItems = clonePointer(prop.MaxItems)
	if prop.Items != nil {
		items := cloneProperty(*prop.Items)
		prop.Items = &items
	}
	return prop
}

func clonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

var productionContracts = mustContracts(systemInfoContract(), serviceRestartContract(),
	systemResourcesContract(), storageVolumesContract(), networkInterfacesContract(),
	serviceListContract(), serviceStatusContract(), processListContract(), softwareInventoryContract(), updatesPendingContract(), securityPostureContract(), certificatesInventoryContract(), sessionListContract(), logsQueryContract(),
	serviceStartContract(), serviceStopContract(), systemRebootContract(), rebootCancelContract(), processTerminateContract(), updatesInstallContract())

// ProductionContracts returns the commands compiled into the agent.
func ProductionContracts() *Contracts { return productionContracts }

func mustContracts(entries ...Contract) *Contracts {
	contracts, err := NewContracts(entries...)
	if err != nil {
		panic(err)
	}
	return contracts
}

func systemInfoContract() Contract {
	return Contract{
		ID:                  "system.info",
		SchemaVersion:       1,
		Risk:                RiskReadOnly,
		DataSensitivity:     SensitivityPublicMachine,
		Platforms:           []string{"linux", "windows"},
		TimeoutCapSeconds:   30,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 10,
		RateBurst:           5,
		Parameters:          Schema{Type: "object", Properties: map[string]Property{}, Required: []string{}},
	}
}

// The four phase-4B service-control and reboot commands (issue
// #70), compiled into the production registry at the 4B.1 pins.
// Timeout is the admission timeout, never the operation
// duration; output caps bound the serialised admission data.
func serviceNameSchema() (Schema, int, int) {
	minLength, maxLength := 1, ServiceRestartServiceNameMaxLength
	return Schema{
		Type: "object",
		Properties: map[string]Property{
			"service_name": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
		},
		Required: []string{"service_name"},
	}, minLength, maxLength
}

func serviceStartContract() Contract {
	schema, _, _ := serviceNameSchema()
	return Contract{
		ID:                  ServiceStartCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "start_service",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilyServiceControl,
		RateBurst:           1,
		Parameters:          schema,
	}
}

func serviceStopContract() Contract {
	schema, _, _ := serviceNameSchema()
	return Contract{
		ID:                  ServiceStopCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "stop_service",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilyServiceControl,
		RateBurst:           1,
		Parameters:          schema,
	}
}

func systemRebootContract() Contract {
	minimum, maximum := 60.0, 604800.0
	return Contract{
		ID:                  SystemRebootCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "schedule_reboot",
		TimeoutCapSeconds:   30,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 60,
		OperationFamily:     OperationFamilySystemReboot,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"delay_seconds": {Type: "integer", Minimum: &minimum, Maximum: &maximum},
				"reason_code": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"maintenance"`),
					json.RawMessage(`"updates"`),
					json.RawMessage(`"operator_request"`),
				}},
			},
			Required: []string{},
		},
		Defaults: map[string]json.RawMessage{
			"delay_seconds": json.RawMessage(`300`),
			"reason_code":   json.RawMessage(`"operator_request"`),
		},
	}
}

// processTerminateContract is the issue #71 production entry:
// a sensitive, identity-bound long operation. session_id is
// optional with NO default (omission is the no-session form;
// an explicit null fails the schema subset), while force
// defaults to false and is materialised before hashing.
func processTerminateContract() Contract {
	pidMinimum, pidMaximum := 2.0, 4194304.0
	sessionMinimum, sessionMaximum := 0.0, 4294967295.0
	nameMin, nameMax := 1, 256
	startedMin, startedMax := 20, 20
	return Contract{
		ID:                  ProcessTerminateCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivitySensitiveData,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "terminate_process",
		TimeoutCapSeconds:   60,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 30,
		OperationFamily:     OperationFamilyProcessTerminate,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"pid":          {Type: "integer", Minimum: &pidMinimum, Maximum: &pidMaximum},
				"process_name": {Type: "string", MinLength: &nameMin, MaxLength: &nameMax},
				"started_at":   {Type: "string", MinLength: &startedMin, MaxLength: &startedMax},
				"session_id":   {Type: "integer", Minimum: &sessionMinimum, Maximum: &sessionMaximum},
				"force":        {Type: "boolean"},
			},
			Required: []string{"pid", "process_name", "started_at"},
		},
		Defaults: map[string]json.RawMessage{
			"force": json.RawMessage(`false`),
		},
	}
}

// updatesInstallContract is the issue #72 production entry:
// a sensitive, exact-list long operation. update_ids uses
// the additive array property type (string items 1..256,
// 1..200 items); reboot_policy and max_duration_minutes
// carry pinned defaults materialised before hashing.
// Timeout (120s) bounds admission only, never the
// operation duration.
func updatesInstallContract() Contract {
	itemMin, itemMax := 1, 256
	minItems, maxItems := 1, 200
	durationMin, durationMax := 15.0, 720.0
	return Contract{
		ID:                  UpdatesInstallCommandID,
		SchemaVersion:       1,
		Risk:                RiskSensitive,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     "install_updates",
		TimeoutCapSeconds:   120,
		OutputCapBytes:      131072,
		RateIntervalSeconds: 3600,
		OperationFamily:     OperationFamilyUpdatesInstall,
		RateBurst:           1,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"update_ids": {
					Type:     "array",
					Items:    &Property{Type: "string", MinLength: &itemMin, MaxLength: &itemMax},
					MinItems: &minItems,
					MaxItems: &maxItems,
				},
				"reboot_policy": {Type: "string", Enum: []json.RawMessage{
					json.RawMessage(`"never"`),
					json.RawMessage(`"if_required_in_window"`),
					json.RawMessage(`"schedule_separately"`),
				}},
				"max_duration_minutes": {Type: "integer", Minimum: &durationMin, Maximum: &durationMax},
			},
			Required: []string{"update_ids"},
		},
		Defaults: map[string]json.RawMessage{
			"reboot_policy":        json.RawMessage(`"never"`),
			"max_duration_minutes": json.RawMessage(`240`),
		},
	}
}

func rebootCancelContract() Contract {
	minLength, maxLength := 1, 36
	return Contract{
		ID:                  RebootCancelCommandID,
		SchemaVersion:       1,
		Risk:                RiskOperate,
		DataSensitivity:     SensitivityOperational,
		Platforms:           []string{"linux", "windows"},
		HelperOperation:     RebootCancelHelperOperation,
		TimeoutCapSeconds:   30,
		OutputCapBytes:      16384,
		RateIntervalSeconds: 10,
		RateBurst:           5,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"operation_id": {Type: "string", MinLength: &minLength, MaxLength: &maxLength},
			},
			Required: []string{"operation_id"},
		},
	}
}
