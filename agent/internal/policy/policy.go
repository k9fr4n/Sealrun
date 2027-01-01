// Package policy implements the read-only local policy: the
// machine-local veto, independent of the server and of the catalogue,
// that decides which catalogue commands may run on this machine and
// within which limits.
//
// Loading is fail-closed. A missing policy file is policy_missing;
// every other defect (unreadable or non-regular file, oversize file,
// invalid UTF-8 or BOM, YAML syntax or structure errors, unknown
// fields, duplicate keys, anchors, aliases, merge keys, explicit
// tags, multiple documents, schema or bounds violations) is
// policy_invalid. On any error Load and Parse return a nil *Policy:
// there is no fallback policy, no partially filled policy and no
// degraded mode. An invalid or missing policy therefore refuses all
// execution; the runner (a later issue) must refuse execution when
// loading fails.
//
// A Policy is immutable after load: its fields are unexported, there
// are no setters, AllowedCommands returns a copy and Limits returns a
// value. This package contains no logging, no goroutines, no network
// access, no environment access and no global state, and no code path
// writes to the policy file: the local administrator edits the file
// with a text editor, and a change takes effect on the next process
// invocation.
package policy

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"gopkg.in/yaml.v3"
)

// Mode is the policy mode: read-only or operate.
type Mode string

// Policy modes. Both modes refuse sensitive commands in v0.1: there is
// no operator authorisation mechanism yet, so operate grants nothing
// beyond read-only today. The distinction is parsed and preserved so
// the file format does not change when the mechanism arrives.
const (
	ModeReadOnly Mode = "read-only"
	ModeOperate  Mode = "operate"
)

// AuditLimits holds the validated local audit-log rotation limits
// from the optional audit: section, after defaults have been
// applied to omitted fields. The bounds constants are duplicated
// in the audit package (which this package must not import); keep
// the two sides in sync and test both.
type AuditLimits struct {
	// MaxSizeBytes is the rotation threshold in bytes
	// (65536..1073741824, default 10485760).
	MaxSizeBytes int64
	// MaxFiles is the number of rotated files kept
	// (audit.log.1 .. .N), 1..50, default 5. The active file
	// is extra.
	MaxFiles int
}

// Limits holds the validated policy limits, after defaults have been
// applied to omitted optional fields.
type Limits struct {
	// MaxParallelJobs bounds concurrent executions (1..16, default 1).
	MaxParallelJobs int
	// DefaultTimeoutSeconds is validated (1..3600, default 30) but
	// reserved for future job duration requests: it has no effect on
	// execution in v0.1.
	DefaultTimeoutSeconds int
	// MaxTimeoutSeconds caps every command timeout (1..3600, default 300).
	MaxTimeoutSeconds int
	// MaxOutputBytes bounds serialised output size (1024..67108864,
	// default 1048576).
	MaxOutputBytes int
}

// Policy is a validated local policy. It is immutable after load: all
// fields are unexported and there is no setter or reload API.
type Policy struct {
	mode            Mode
	allowedCommands []string
	allowedSet      map[string]struct{}
	// sensitiveServices is the optional exact-match service
	// allowlist for service.restart (issue #41). Absent means
	// empty: no service may be restarted.
	sensitiveServices []string
	sensitiveSet      map[string]struct{}
	limits            Limits
	auditLimits       AuditLimits

	maxSensitivity  string
	optIns          DataOptIns
	logSources      []string
	checkTypes      []string
	readOnlyPerHour int
}

// Decision is the outcome of Authorize. ReasonCode is empty if and
// only if Allowed is true; on refusal it equals the code of the
// returned rejection error.
type Decision struct {
	// Allowed reports whether the command may run.
	Allowed bool
	// ReasonCode is the rejection reason code, or "" when allowed.
	ReasonCode string
}

const (
	maxPolicyBytes       = 65536
	maxAllowedCommands   = 256
	maxCommandIDLength   = 128
	maxSensitiveServices = 64

	maxReadOnlyJobsPerHour = 120

	defaultMaxParallelJobs       = 1
	defaultDefaultTimeoutSeconds = 30
	defaultMaxTimeoutSeconds     = 300
	defaultMaxOutputBytes        = 1048576

	minMaxParallelJobs = 1
	maxMaxParallelJobs = 16
	minTimeoutSeconds  = 1
	maxTimeoutSeconds  = 3600
	minMaxOutputBytes  = 1024
	maxMaxOutputBytes  = 67108864

	// Audit bounds/defaults. Duplicated in the audit package
	// (audit.Config.Validate); keep in sync.
	defaultAuditMaxSizeBytes = 10485760 // 10 MiB
	defaultAuditMaxFiles     = 5
	minAuditMaxSizeBytes     = 65536
	maxAuditMaxSizeBytes     = 1073741824 // 1 GiB
	minAuditMaxFiles         = 1
	maxAuditMaxFiles         = 50
)

// Load reads, strictly validates and returns the policy at path. It
// follows symlinks (configuration management legitimately symlinks
// config); the target must be a regular file of at most 65536 bytes.
// A missing file (including a dangling symlink or a missing parent
// directory) fails with policy_missing; an empty path, a non-regular
// file, an unreadable or oversize file and every content defect fail
// with policy_invalid. On any error the returned policy is nil.
func Load(path string) (*Policy, error) {
	if path == "" {
		return nil, policyInvalid("policy path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, policyMissing()
		}
		return nil, policyInvalid("cannot stat policy file")
	}
	// Stat follows symlinks, so a symlink to a regular file is
	// acceptable; a directory, device or FIFO is not.
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, policyInvalid("policy path is not a regular file")
	}
	if info.Size() > maxPolicyBytes {
		return nil, policyInvalid("file exceeds 65536 bytes")
	}
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, policyMissing()
		}
		return nil, policyInvalid("cannot read policy file")
	}
	defer func() { _ = file.Close() }()
	// Read at most one byte past the cap so the size limit holds even
	// if the file grows between stat and read.
	data, err := io.ReadAll(io.LimitReader(file, maxPolicyBytes+1))
	if err != nil {
		return nil, policyInvalid("cannot read policy file")
	}
	if len(data) > maxPolicyBytes {
		return nil, policyInvalid("file exceeds 65536 bytes")
	}
	return Parse(data)
}

// Parse strictly validates policy bytes and returns the validated
// policy. It applies the same size, UTF-8, BOM and schema rules as
// Load. On any error the returned policy is nil. Parse neither
// retains nor mutates the caller's slice.
func Parse(data []byte) (*Policy, error) {
	if len(data) > maxPolicyBytes {
		return nil, policyInvalid("file exceeds 65536 bytes")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, policyInvalid("UTF-8 BOM is not allowed")
	}
	if !utf8.Valid(data) {
		return nil, policyInvalid("invalid UTF-8")
	}
	// Work on a copy so the caller's slice is never retained.
	copied := append([]byte(nil), data...)
	if err := structuralPass(copied); err != nil {
		return nil, err
	}
	raw, err := typedPass(copied)
	if err != nil {
		return nil, err
	}
	return validate(raw)
}

// Mode returns the policy mode, or "" for a nil policy.
func (p *Policy) Mode() Mode {
	if p == nil {
		return ""
	}
	return p.mode
}

// AllowedCommands returns a copy of the allowed command IDs in file
// order, or nil for a nil policy. Mutating the returned slice does
// not affect the policy.
func (p *Policy) AllowedCommands() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.allowedCommands))
	copy(out, p.allowedCommands)
	return out
}

// SensitiveServices returns a copy of the exact-match service
// names the policy allows for service.restart, in file order,
// or nil for a nil policy (or when the field is absent).
func (p *Policy) SensitiveServices() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.sensitiveServices))
	copy(out, p.sensitiveServices)
	return out
}

// SensitiveServiceAllowed reports whether name is exactly
// listed in sensitive_services (issue #41 pipeline step 12b).
// The comparison is exact byte equality on both platforms: no
// normalisation, lower-casing, wildcard, prefix or
// regular-expression form exists. A nil policy allows nothing.
func (p *Policy) SensitiveServiceAllowed(name string) bool {
	if p == nil {
		return false
	}
	_, ok := p.sensitiveSet[name]
	return ok
}

// Limits returns a value copy of the validated limits (with defaults
// applied), or the zero Limits for a nil policy.
func (p *Policy) Limits() Limits {
	if p == nil {
		return Limits{}
	}
	return p.limits
}

// AuditLimits returns a value copy of the validated audit rotation
// limits (with defaults applied to omitted audit fields), or the
// zero AuditLimits for a nil policy.
func (p *Policy) AuditLimits() AuditLimits {
	if p == nil {
		return AuditLimits{}
	}
	return p.auditLimits
}

// Authorize decides whether cmd may run under this policy, checking
// in this precedence order: (1) the command descriptor is well-formed
// (catalogue_invalid otherwise), (2) the command ID is listed
// (policy_command_not_allowed otherwise), (3) the risk is acceptable
// in v0.1. Sensitive commands are refused in both modes in v0.1 with
// policy_sensitive_not_authorised: operate grants nothing beyond
// read-only until an operator authorisation mechanism exists. A nil
// policy refuses with policy_missing. On refusal the error code
// equals Decision.ReasonCode; on allow the error is nil and
// ReasonCode is empty. Platforms and Parameters are ignored: they
// belong to the catalogue and runner gates.
func (p *Policy) Authorize(cmd catalogue.Command) (Decision, error) {
	if p == nil {
		return refuse(rejection.CodePolicyMissing, "policy file is missing")
	}
	if !validDescriptor(cmd) {
		return refuse(rejection.CodeCatalogueInvalid, "catalogue command descriptor is invalid")
	}
	if _, ok := p.allowedSet[cmd.ID]; !ok {
		// The ID is echoed only here, after it has passed the
		// descriptor (ID pattern) check above.
		return refuse(rejection.CodePolicyCommandNotAllowed,
			"command %q is not allowed by local policy", cmd.ID)
	}
	if cmd.Risk == catalogue.RiskOperate && p.mode != ModeOperate {
		return refuse(rejection.CodePolicyOperateNotAuthorised,
			"command %q requires policy mode operate", cmd.ID)
	}
	if cmd.Risk == catalogue.RiskSensitive && p.mode != ModeOperate {
		return refuse(rejection.CodePolicySensitiveNotAuthorised,
			"command %q is sensitive and policy mode is read-only", cmd.ID)
	}
	if !p.DataAllowed(cmd.DataSensitivity) {
		return refuse(rejection.CodePolicyDataNotAllowed,
			"command %q exceeds the local data sensitivity ceiling", cmd.ID)
	}
	if cmd.Risk == catalogue.RiskSensitive {
		return refuse(rejection.CodePolicySensitiveNotAuthorised,
			"command %q is sensitive and operator authorisation is not available in this version", cmd.ID)
	}
	return Decision{Allowed: true, ReasonCode: ""}, nil
}

// EffectiveTimeout returns min(cmd.MaxTimeoutSeconds,
// limits.MaxTimeoutSeconds) seconds, for a well-formed descriptor and
// a non-nil policy; it returns 0 otherwise (nil policy or malformed
// descriptor). DefaultTimeoutSeconds plays no part in the computation
// in v0.1. A zero timeout must never be treated as "no timeout": the
// runner authorises first and never executes on a refusal or on a
// zero effective timeout. No policy value can make the result exceed
// the catalogue maximum.
func (p *Policy) EffectiveTimeout(cmd catalogue.Command) time.Duration {
	if p == nil || !validDescriptor(cmd) {
		return 0
	}
	seconds := cmd.MaxTimeoutSeconds
	if p.limits.MaxTimeoutSeconds < seconds {
		seconds = p.limits.MaxTimeoutSeconds
	}
	return time.Duration(seconds) * time.Second
}

func refuse(code, format string, args ...any) (Decision, error) {
	return Decision{Allowed: false, ReasonCode: code}, rejection.New(code, format, args...)
}

func policyMissing() error {
	return rejection.New(rejection.CodePolicyMissing, "policy file is missing")
}

// policyInvalid builds a policy_invalid rejection whose message names
// the field or rule but never the offending value, file content or
// raw parser error text.
func policyInvalid(rule string) error {
	return rejection.New(rejection.CodePolicyInvalid, "policy is invalid: %s", rule)
}

// validDescriptor reports whether a catalogue command descriptor is
// well-formed enough for policy decisions: the ID matches the command
// ID pattern, the risk is exactly "read-only" or "sensitive", and the
// catalogue timeout is within 1..3600. It guards programming errors
// in callers; a verified catalogue from the catalogue package can
// never produce a malformed descriptor.
func validDescriptor(cmd catalogue.Command) bool {
	if !isCommandIDPattern(cmd.ID) {
		return false
	}
	if cmd.Risk != catalogue.RiskReadOnly && cmd.Risk != catalogue.RiskOperate && cmd.Risk != catalogue.RiskSensitive {
		return false
	}
	if cmd.MaxTimeoutSeconds < 1 || cmd.MaxTimeoutSeconds > 3600 {
		return false
	}
	return true
}

// isCommandIDPattern reports whether s matches
// ^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$.
func isCommandIDPattern(s string) bool {
	if s == "" {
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
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9') {
				return false
			}
		}
	}
	return true
}

type rawLimits struct {
	MaxParallelJobs       *int `yaml:"max_parallel_jobs"`
	DefaultTimeoutSeconds *int `yaml:"default_timeout_seconds"`
	MaxTimeoutSeconds     *int `yaml:"max_timeout_seconds"`
	MaxOutputBytes        *int `yaml:"max_output_bytes"`

	MaxReadOnlyJobsPerHour *int `yaml:"max_read_only_jobs_per_hour"`
}

type rawAudit struct {
	MaxSizeBytes *int64 `yaml:"max_size_bytes"`
	MaxFiles     *int   `yaml:"max_files"`
}

type rawPolicy struct {
	Version           *int       `yaml:"version"`
	Mode              *string    `yaml:"mode"`
	AllowedCommands   *[]string  `yaml:"allowed_commands"`
	SensitiveServices *[]string  `yaml:"sensitive_services"`
	Limits            *rawLimits `yaml:"limits"`
	Audit             *rawAudit  `yaml:"audit"`
	Data              *rawData   `yaml:"data"`
	Logs              *rawLogs   `yaml:"logs"`
	Checks            *rawChecks `yaml:"checks"`
}

// structuralPass decodes the bytes into a YAML node tree and rejects
// every structural defect the typed decoder cannot reliably reject:
// syntax via the parser, empty or multiple documents, a non-mapping
// root, anchors, aliases, merge keys, explicit tags, non-string or
// complex mapping keys, duplicate keys, unknown fields at the two
// known levels, and field values whose YAML tag or spelling is not
// the pinned decimal-integer or string form (which also rejects
// explicit nulls, quoted numbers, floats, booleans and unit suffixes).
func structuralPass(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if err == io.EOF {
			return policyInvalid("empty document")
		}
		return policyInvalid("invalid YAML syntax")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return policyInvalid("multiple documents are not allowed")
		}
		return policyInvalid("invalid YAML syntax")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return policyInvalid("top level must be a mapping")
	}
	root := doc.Content[0]
	if err := walkNodes(root); err != nil {
		return err
	}
	if root.Kind != yaml.MappingNode || root.Tag != "!!map" {
		return policyInvalid("top level must be a mapping")
	}
	version2Field := false
	for i := 0; i < len(root.Content); i += 2 {
		key := root.Content[i].Value
		value := root.Content[i+1]
		switch key {
		case "data":
			version2Field = true
			if err := checkData(value); err != nil {
				return err
			}
		case "logs":
			version2Field = true
			if err := checkListMapping(value, "logs", "allowed_sources"); err != nil {
				return err
			}
		case "checks":
			version2Field = true
			if err := checkListMapping(value, "checks", "allowed_types"); err != nil {
				return err
			}
		case "version":
			if err := checkDecimalInt(value, "version must be a decimal integer"); err != nil {
				return err
			}
		case "mode":
			if err := checkString(value, "mode must be a string"); err != nil {
				return err
			}
		case "allowed_commands":
			if err := checkStringSequence(value, "allowed_commands"); err != nil {
				return err
			}
		case "sensitive_services":
			if err := checkStringSequence(value, "sensitive_services"); err != nil {
				return err
			}
		case "limits":
			if err := checkLimits(value); err != nil {
				return err
			}
		case "audit":
			if err := checkAudit(value); err != nil {
				return err
			}
		default:
			return policyInvalid("unknown field")
		}
	}
	if isVersion1(root) && (version2Field || hasKey(root, "limits", "max_read_only_jobs_per_hour")) {
		return policyInvalid("field requires version 2")
	}
	return nil
}

func isVersion1(root *yaml.Node) bool {
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "version" {
			return root.Content[i+1].Value == "1"
		}
	}
	return false
}

func hasKey(root *yaml.Node, section, key string) bool {
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value != section {
			continue
		}
		node := root.Content[i+1]
		for j := 0; j < len(node.Content); j += 2 {
			if node.Content[j].Value == key {
				return true
			}
		}
	}
	return false
}

// walkNodes rejects anchors, aliases, explicit tags, merge keys,
// non-string or complex mapping keys and duplicate mapping keys
// anywhere in the tree.
func walkNodes(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Anchor != "" {
		return policyInvalid("anchor is not allowed")
	}
	if node.Kind == yaml.AliasNode || node.Alias != nil {
		return policyInvalid("alias is not allowed")
	}
	if node.Style&yaml.TaggedStyle != 0 {
		return policyInvalid("explicit tag is not allowed")
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			value := node.Content[i+1]
			if key.Tag == "!!merge" {
				return policyInvalid("merge key is not allowed")
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return policyInvalid("mapping key must be a string")
			}
			if err := walkNodes(key); err != nil {
				return err
			}
			if _, dup := seen[key.Value]; dup {
				return policyInvalid("duplicate key")
			}
			seen[key.Value] = struct{}{}
			if err := walkNodes(value); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if err := walkNodes(child); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		// Leaf: anchor, alias and tag checks above suffice.
	default:
		return policyInvalid("invalid YAML structure")
	}
	return nil
}

func checkDecimalInt(node *yaml.Node, rule string) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!int" || !isDecimalInteger(node.Value) {
		return policyInvalid(rule)
	}
	return nil
}

func checkString(node *yaml.Node, rule string) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return policyInvalid(rule)
	}
	return nil
}

func checkStringSequence(node *yaml.Node, field string) error {
	if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" {
		return policyInvalid(field + " must be a list")
	}
	for _, entry := range node.Content {
		if entry.Kind != yaml.ScalarNode || entry.Tag != "!!str" {
			return policyInvalid(field + " entries must be strings")
		}
	}
	return nil
}

func checkLimits(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return policyInvalid("limits must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "max_parallel_jobs", "default_timeout_seconds",
			"max_timeout_seconds", "max_output_bytes", "max_read_only_jobs_per_hour":
			if err := checkDecimalInt(value, key+" must be a decimal integer"); err != nil {
				return err
			}
		default:
			return policyInvalid("unknown field")
		}
	}
	return nil
}

func checkAudit(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return policyInvalid("audit must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "max_size_bytes", "max_files":
			if err := checkDecimalInt(value, key+" must be a decimal integer"); err != nil {
				return err
			}
		default:
			return policyInvalid("unknown field")
		}
	}
	return nil
}

// isDecimalInteger reports whether s matches ^-?(0|[1-9][0-9]*)$:
// decimal integers only, no hex, octal, signs other than a leading
// minus, underscores, fractions or unit suffixes.
func isDecimalInteger(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	if s[i] == '0' {
		return len(s) == i+1
	}
	if s[i] < '1' || s[i] > '9' {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// typedPass decodes the same bytes with strict known-fields decoding
// into pointer fields (so presence vs absence is observable) and
// confirms there is no second document.
func typedPass(data []byte) (*rawPolicy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw rawPolicy
	if err := dec.Decode(&raw); err != nil {
		if err == io.EOF {
			return nil, policyInvalid("empty document")
		}
		return nil, policyInvalid("invalid YAML syntax")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, policyInvalid("multiple documents are not allowed")
		}
		return nil, policyInvalid("invalid YAML syntax")
	}
	return &raw, nil
}

// validate applies required-field, enum, ID, duplicate, count and
// bounds rules to the typed decoding, then defaults.
func validate(raw *rawPolicy) (*Policy, error) {
	if raw.Version == nil {
		return nil, policyInvalid("version is required")
	}
	if *raw.Version != 1 && *raw.Version != 2 {
		return nil, policyInvalid("version must be 1 or 2")
	}
	if raw.Mode == nil {
		return nil, policyInvalid("mode is required")
	}
	mode := Mode(*raw.Mode)
	if mode != ModeReadOnly && mode != ModeOperate {
		return nil, policyInvalid("mode must be read-only or operate")
	}
	if raw.AllowedCommands == nil {
		return nil, policyInvalid("allowed_commands is required")
	}
	allowed := *raw.AllowedCommands
	if len(allowed) > maxAllowedCommands {
		return nil, policyInvalid("allowed_commands exceeds 256 entries")
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		if len(id) > maxCommandIDLength || !isCommandIDPattern(id) {
			return nil, policyInvalid("allowed_commands contains an invalid command ID")
		}
		if _, dup := allowedSet[id]; dup {
			return nil, policyInvalid("duplicate entry in allowed_commands")
		}
		allowedSet[id] = struct{}{}
	}
	// sensitive_services (issue #41): optional, 0..64 exact
	// service names in the pinned grammar, no duplicates. Any
	// defect (wildcard, empty string, duplicate, 65th entry or
	// non-string entry, already rejected structurally) makes
	// the whole policy policy_invalid: a malformed allowlist
	// fails closed as a broken policy, never a partial list.
	// Absent means empty.
	var sensitive []string
	sensitiveSet := make(map[string]struct{})
	if raw.SensitiveServices != nil {
		sensitive = *raw.SensitiveServices
		if len(sensitive) > maxSensitiveServices {
			return nil, policyInvalid("sensitive_services exceeds 64 entries")
		}
		for _, name := range sensitive {
			if !helperipc.ServiceNameValid(name) {
				return nil, policyInvalid("sensitive_services contains a name outside the pinned grammar")
			}
			if _, dup := sensitiveSet[name]; dup {
				return nil, policyInvalid("duplicate entry in sensitive_services")
			}
			sensitiveSet[name] = struct{}{}
		}
	}
	limits := Limits{
		MaxParallelJobs:       defaultMaxParallelJobs,
		DefaultTimeoutSeconds: defaultDefaultTimeoutSeconds,
		MaxTimeoutSeconds:     defaultMaxTimeoutSeconds,
		MaxOutputBytes:        defaultMaxOutputBytes,
	}
	if raw.Limits != nil {
		if raw.Limits.MaxParallelJobs != nil {
			v := *raw.Limits.MaxParallelJobs
			if v < minMaxParallelJobs || v > maxMaxParallelJobs {
				return nil, policyInvalid("max_parallel_jobs is outside 1..16")
			}
			limits.MaxParallelJobs = v
		}
		if raw.Limits.DefaultTimeoutSeconds != nil {
			v := *raw.Limits.DefaultTimeoutSeconds
			if v < minTimeoutSeconds || v > maxTimeoutSeconds {
				return nil, policyInvalid("default_timeout_seconds is outside 1..3600")
			}
			limits.DefaultTimeoutSeconds = v
		}
		if raw.Limits.MaxTimeoutSeconds != nil {
			v := *raw.Limits.MaxTimeoutSeconds
			if v < minTimeoutSeconds || v > maxTimeoutSeconds {
				return nil, policyInvalid("max_timeout_seconds is outside 1..3600")
			}
			limits.MaxTimeoutSeconds = v
		}
		if raw.Limits.MaxOutputBytes != nil {
			v := *raw.Limits.MaxOutputBytes
			if v < minMaxOutputBytes || v > maxMaxOutputBytes {
				return nil, policyInvalid("max_output_bytes is outside 1024..67108864")
			}
			limits.MaxOutputBytes = v
		}
	}
	if limits.DefaultTimeoutSeconds > limits.MaxTimeoutSeconds {
		return nil, policyInvalid("default_timeout_seconds must not exceed max_timeout_seconds")
	}
	auditLimits := AuditLimits{
		MaxSizeBytes: defaultAuditMaxSizeBytes,
		MaxFiles:     defaultAuditMaxFiles,
	}
	if raw.Audit != nil {
		if raw.Audit.MaxSizeBytes != nil {
			v := *raw.Audit.MaxSizeBytes
			if v < minAuditMaxSizeBytes || v > maxAuditMaxSizeBytes {
				return nil, policyInvalid("max_size_bytes is outside 65536..1073741824")
			}
			auditLimits.MaxSizeBytes = v
		}
		if raw.Audit.MaxFiles != nil {
			v := *raw.Audit.MaxFiles
			if v < minAuditMaxFiles || v > maxAuditMaxFiles {
				return nil, policyInvalid("max_files is outside 1..50")
			}
			auditLimits.MaxFiles = v
		}
	}
	copied := make([]string, len(allowed))
	copy(copied, allowed)
	copiedSensitive := make([]string, len(sensitive))
	copy(copiedSensitive, sensitive)
	policy := &Policy{
		mode:              mode,
		allowedCommands:   copied,
		allowedSet:        allowedSet,
		sensitiveServices: copiedSensitive,
		sensitiveSet:      sensitiveSet,
		limits:            limits,
		auditLimits:       auditLimits,
	}
	if err := policy.applyVersion2(raw); err != nil {
		return nil, err
	}
	return policy, nil
}

// DataOptIns gates individual sensitive fields inside commands whose
// overall sensitivity already passed. All default to false.
type DataOptIns struct {
	ProcessOwner       bool
	ProcessCommandLine bool
	SessionIdentity    bool
	LogMessages        bool
	MountPaths         bool
	InstallPaths       bool
}

// Allows reports whether the opt-in named as in the policy file is set.
// An unknown name is refused.
func (o DataOptIns) Allows(name string) bool {
	switch name {
	case "allow_process_owner":
		return o.ProcessOwner
	case "allow_process_command_line":
		return o.ProcessCommandLine
	case "allow_session_identity":
		return o.SessionIdentity
	case "allow_log_messages":
		return o.LogMessages
	case "allow_mount_paths":
		return o.MountPaths
	case "allow_install_paths":
		return o.InstallPaths
	}
	return false
}

// DataAllowed reports whether a data sensitivity level is within
// data.max_sensitivity. An empty level (a format 1 command with no
// contract, which never executes) counts as operational.
func (p *Policy) DataAllowed(level string) bool {
	if p == nil {
		return false
	}
	if level == "" {
		level = catalogue.SensitivityOperational
	}
	rank := catalogue.SensitivityRank(level)
	return rank > 0 && rank <= catalogue.SensitivityRank(p.maxSensitivity)
}

// DataOptIns returns the field-level opt-ins.
func (p *Policy) DataOptIns() DataOptIns {
	if p == nil {
		return DataOptIns{}
	}
	return p.optIns
}

// LogSources returns a copy of logs.allowed_sources.
func (p *Policy) LogSources() []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.logSources)
}

// LogSourceAllowed reports whether source is an exact member of
// logs.allowed_sources (the logs.query source gate).
func (p *Policy) LogSourceAllowed(source string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.logSources, source)
}

// CheckTypes returns a copy of checks.allowed_types.
func (p *Policy) CheckTypes() []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.checkTypes)
}

// MaxReadOnlyJobsPerHour returns the global read-only rate limit.
func (p *Policy) MaxReadOnlyJobsPerHour() int {
	if p == nil {
		return 0
	}
	return p.readOnlyPerHour
}

var (
	logSourceSet = []string{"system", "security", "application", "auth", "journal"}
	checkTypeSet = []string{
		"disk_free_percent", "service_state", "certificate_expiry",
		"security_updates_pending_age", "reboot_pending_age", "memory_used_percent",
		"cpu_used_percent", "antivirus_state", "server_contact_age",
	}
)

type rawData struct {
	MaxSensitivity          *string `yaml:"max_sensitivity"`
	AllowProcessOwner       *bool   `yaml:"allow_process_owner"`
	AllowProcessCommandLine *bool   `yaml:"allow_process_command_line"`
	AllowSessionIdentity    *bool   `yaml:"allow_session_identity"`
	AllowLogMessages        *bool   `yaml:"allow_log_messages"`
	AllowMountPaths         *bool   `yaml:"allow_mount_paths"`
	AllowInstallPaths       *bool   `yaml:"allow_install_paths"`
}

type rawLogs struct {
	AllowedSources *[]string `yaml:"allowed_sources"`
}

type rawChecks struct {
	AllowedTypes *[]string `yaml:"allowed_types"`
}

func checkMapping(node *yaml.Node, field string, check func(key string, value *yaml.Node) error) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return policyInvalid(field + " must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		if err := check(node.Content[i].Value, node.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func checkData(node *yaml.Node) error {
	return checkMapping(node, "data", func(key string, value *yaml.Node) error {
		switch key {
		case "max_sensitivity":
			return checkString(value, "max_sensitivity must be a string")
		case "allow_process_owner", "allow_process_command_line", "allow_session_identity",
			"allow_log_messages", "allow_mount_paths", "allow_install_paths":
			if value.Kind != yaml.ScalarNode || value.Tag != "!!bool" {
				return policyInvalid(key + " must be a boolean")
			}
			return nil
		}
		return policyInvalid("unknown field")
	})
}

func checkListMapping(node *yaml.Node, field, list string) error {
	return checkMapping(node, field, func(key string, value *yaml.Node) error {
		if key != list {
			return policyInvalid("unknown field")
		}
		return checkStringSequence(value, list)
	})
}

func closedList(values, set []string, field string) ([]string, error) {
	for i, value := range values {
		if !slices.Contains(set, value) {
			return nil, policyInvalid(field + " contains an unknown value")
		}
		if slices.Contains(values[:i], value) {
			return nil, policyInvalid("duplicate entry in " + field)
		}
	}
	return slices.Clone(values), nil
}

func (p *Policy) applyVersion2(raw *rawPolicy) error {
	p.maxSensitivity = catalogue.SensitivityOperational
	p.logSources = []string{"system"}
	p.checkTypes = []string{}
	p.readOnlyPerHour = maxReadOnlyJobsPerHour
	if raw.Limits != nil && raw.Limits.MaxReadOnlyJobsPerHour != nil {
		v := *raw.Limits.MaxReadOnlyJobsPerHour
		if v < 1 || v > maxReadOnlyJobsPerHour {
			return policyInvalid("max_read_only_jobs_per_hour is outside 1..120")
		}
		p.readOnlyPerHour = v
	}
	if data := raw.Data; data != nil {
		if data.MaxSensitivity != nil {
			if catalogue.SensitivityRank(*data.MaxSensitivity) == 0 {
				return policyInvalid("max_sensitivity is not a known level")
			}
			p.maxSensitivity = *data.MaxSensitivity
		}
		set := func(v *bool) bool { return v != nil && *v }
		p.optIns = DataOptIns{
			ProcessOwner:       set(data.AllowProcessOwner),
			ProcessCommandLine: set(data.AllowProcessCommandLine),
			SessionIdentity:    set(data.AllowSessionIdentity),
			LogMessages:        set(data.AllowLogMessages),
			MountPaths:         set(data.AllowMountPaths),
			InstallPaths:       set(data.AllowInstallPaths),
		}
	}
	if raw.Logs != nil && raw.Logs.AllowedSources != nil {
		sources, err := closedList(*raw.Logs.AllowedSources, logSourceSet, "allowed_sources")
		if err != nil {
			return err
		}
		p.logSources = sources
	}
	if raw.Checks != nil && raw.Checks.AllowedTypes != nil {
		types, err := closedList(*raw.Checks.AllowedTypes, checkTypeSet, "allowed_types")
		if err != nil {
			return err
		}
		p.checkTypes = types
	}
	return nil
}

// EffectiveOutputCap returns the tightest of the policy limit, the
// catalogue declaration and the registry cap on serialised data.
func (p *Policy) EffectiveOutputCap(cmd catalogue.Command) int {
	if p == nil {
		return 0
	}
	limit := p.limits.MaxOutputBytes
	if cmd.MaxOutputBytes > 0 {
		limit = min(limit, cmd.MaxOutputBytes)
	}
	if contract, ok := catalogue.ProductionContracts().Lookup(cmd.ID); ok {
		limit = min(limit, contract.OutputCapBytes)
	}
	return limit
}

// GatedFieldsAllowed reports whether every gated field requested by
// params meets its local conditions: its boolean opt-in, when the
// gate names one, and the data ceiling, when the gate names a
// sensitivity level. A sensitivity-only gate (the MAC address of
// network.interfaces) needs no boolean opt-in.
func (p *Policy) GatedFieldsAllowed(gates []catalogue.GatedField, params []byte) bool {
	if len(gates) == 0 {
		return true
	}
	var values map[string]any
	if err := json.Unmarshal(params, &values); err != nil {
		return false
	}
	for _, gate := range gates {
		if values[gate.Parameter] != true {
			continue
		}
		if (gate.OptIn != "" && !p.DataOptIns().Allows(gate.OptIn)) ||
			(gate.Sensitivity != "" && !p.DataAllowed(gate.Sensitivity)) {
			return false
		}
	}
	return true
}
