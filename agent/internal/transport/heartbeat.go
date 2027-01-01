// The heartbeat exchange: POST /v1/heartbeat with the exact
// pinned payload, strict response validation, server-time skew
// recording and clamping of the server-suggested interval.
//
// The request carries exactly the pinned fields and nothing else:
// no hostname, no IP addresses, no operating system, no parameter
// values, no secrets, no enrolment token. Capabilities are
// ["heartbeat.v1"], plus the phase-3 "operator-authorisation.v1"
// hint exactly when the status provider reports operator
// authorisation is advertised (a non-revoked operator anchor is
// provisioned and local policy mode is operate; see the jobs
// package), plus "renewal.v1" and "trust-rotation.v1"
// unconditionally (issue #44 amendment H). The capability is a
// hint only and authorises nothing; survey data is never
// announced beyond liveness (threat model §5 metadata
// minimisation). The trust_bundle_versions object (amendment H)
// carries accepted bundle versions per role, 0 while only
// bootstrap trust exists. Signed-update amendment F adds
// agent_build_number and update_outcome to the request,
// the signed-update.v1 capability, and the optional
// update_hint response object (no URL ever). Issue #68
// amended pin A adds the optional events_v1 response field:
// only after it signals support does the request announce
// checks.v1 and events.v1, so an old server's accepted
// heartbeat shape is unchanged before opt-in.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
)

// Heartbeat size caps, both directions (protocol §2).
const (
	maxHeartbeatRequestBytes  = 16 << 10
	maxHeartbeatResponseBytes = 16 << 10
)

// Pinned hint bounds and skew-reporting bound.
const (
	minHintSeconds       = 30
	maxHintSeconds       = 300
	degradedSkewSeconds  = 300
	defaultHeartbeatSecs = 60
)

// heartbeatRequestBody is the pinned POST /v1/heartbeat request:
// exactly these fields, in this order, all required. The
// trust_bundle_versions field is issue #44 amendment H.
type heartbeatRequestBody struct {
	ProtocolVersion     string                  `json:"protocol_version"`
	MachineID           string                  `json:"machine_id"`
	AgentVersion        string                  `json:"agent_version"`
	CatalogueVersion    uint64                  `json:"catalogue_version"`
	UptimeSeconds       int64                   `json:"uptime_seconds"`
	Jobs                heartbeatJobs           `json:"jobs"`
	Capabilities        []string                `json:"capabilities"`
	TrustBundleVersions trustBundleVersionsBody `json:"trust_bundle_versions"`
	// RevocationVersions is the amendment H field (issue
	// #45): accepted revocation list_version per role.
	RevocationVersions revocationVersionsBody `json:"revocation_versions"`
	// AgentBuildNumber and UpdateOutcome are signed-update
	// amendment F, after revocation_versions and before
	// sent_at, in this exact order.
	AgentBuildNumber uint64 `json:"agent_build_number"`
	UpdateOutcome    string `json:"update_outcome"`
	SentAt           string `json:"sent_at"`
	// Operations is the phase-4B operations counter object,
	// present exactly when the provider reports the server
	// has opted in (operations_v1): before opt-in the field
	// is omitted and the request is byte-identical to the
	// pre-4B.1 shape an old server accepts.
	Operations *operationsBody `json:"operations,omitempty"`
}

// operationsBody is the heartbeat operations counter object:
// exactly {active, unacked_terminal}, bounded integers, no
// operation identifier or detail of any kind.
type operationsBody struct {
	Active          int `json:"active"`
	UnackedTerminal int `json:"unacked_terminal"`
}

// UpdateOutcomeNone and the other pinned heartbeat update
// outcome values (amendment F). The provider reports the last
// update outcome; anything outside this set is reported as
// none.
const (
	UpdateOutcomeNone       = "none"
	UpdateOutcomeStaged     = "staged"
	UpdateOutcomeHeld       = "held"
	UpdateOutcomeInstalling = "installing"
	UpdateOutcomeCommitted  = "committed"
	UpdateOutcomeRolledBack = "rolled_back"
	UpdateOutcomeFailed     = "failed"
	UpdateOutcomeRejected   = "rejected"
)

func validUpdateOutcome(s string) bool {
	switch s {
	case UpdateOutcomeNone, UpdateOutcomeStaged, UpdateOutcomeHeld,
		UpdateOutcomeInstalling, UpdateOutcomeCommitted, UpdateOutcomeRolledBack,
		UpdateOutcomeFailed, UpdateOutcomeRejected:
		return true
	}
	return false
}

// TrustBundleVersions is the amendment H per-role accepted
// bundle_version map (0 while only bootstrap trust exists
// for a role), carried in heartbeat requests and advertised
// as hints in responses. A hint is never trusted.
type TrustBundleVersions struct {
	Catalogue  uint64
	JobSigning uint64
	Operator   uint64
	Update     uint64
	CA         uint64
}

type trustBundleVersionsBody struct {
	Catalogue  uint64 `json:"catalogue"`
	JobSigning uint64 `json:"job_signing"`
	Operator   uint64 `json:"operator"`
	Update     uint64 `json:"update"`
	CA         uint64 `json:"ca"`
}

func (v TrustBundleVersions) body() trustBundleVersionsBody {
	return trustBundleVersionsBody(v)
}

// trustBundleVersionProvider is the optional StatusProvider
// extension supplying accepted bundle versions (amendment
// H), mirroring OperatorAuthorisationAdvertised.
type trustBundleVersionProvider interface {
	TrustBundleVersions() TrustBundleVersions
}

// RevocationVersions is the amendment H per-role accepted
// revocation list_version map (issue #45), carried in
// heartbeat requests and advertised as hints in responses.
// The wire shape mirrors TrustBundleVersions exactly.
type RevocationVersions = TrustBundleVersions

type revocationVersionsBody = trustBundleVersionsBody

// revocationVersionProvider is the optional StatusProvider
// extension supplying accepted revocation versions.
type revocationVersionProvider interface {
	RevocationVersions() RevocationVersions
}

// checksEventsAdvertisedProvider is the optional
// StatusProvider extension reporting that the server has
// opted in to the local checks/events protocol (issue #68
// amended pin A) and the agent may announce checks.v1 and
// events.v1. Providers without the method never announce
// them, so the pre-opt-in heartbeat request is byte-identical
// to the merged shape an old server accepts.
type checksEventsAdvertisedProvider interface {
	ChecksEventsAdvertised() bool
}

// operationsProvider is the optional StatusProvider extension
// reporting the phase-4B server opt-in (operations_v1) and the
// bounded operation counters. Providers without the methods
// never announce operations.v1 and never carry the operations
// field, keeping the pre-opt-in heartbeat byte-identical.
type operationsProvider interface {
	OperationsAdvertised() bool
	OperationsCounters() (active, unacked int)
}

// updateBuildProvider and updateOutcomeProvider are the
// optional StatusProvider extensions supplying the signed
// update build number and last update outcome (amendment F).
type updateBuildProvider interface {
	AgentBuildNumber() uint64
}

type updateOutcomeProvider interface {
	UpdateOutcome() string
}

type heartbeatJobs struct {
	CompletedTotal uint64 `json:"completed_total"`
	RejectedTotal  uint64 `json:"rejected_total"`
	FailedTotal    uint64 `json:"failed_total"`
}

// HeartbeatResponse is a validated heartbeat response. Optional
// fields are pointers so presence is observable: an absent hint
// falls back to the configured interval, while a present hint is
// clamped. CatalogueVersion and JobsAvailable are hints recorded
// in status; in this issue they are otherwise ignored (catalogue
// sync and job polling consume them in their own issues, with
// their own clamping).
type HeartbeatResponse struct {
	ServerTime           time.Time
	NextHeartbeatSeconds *int64
	CatalogueVersion     *uint64
	JobsAvailable        bool
	// TrustBundleVersions, when the server advertises it,
	// is a hint only (amendment H): higher per-role versions
	// trigger a clamped bundle fetch, never trust.
	TrustBundleVersions *TrustBundleVersions
	// RevocationVersions, when the server advertises it, is
	// a hint only (issue #45 amendment H): higher per-role
	// list versions trigger a clamped revocation fetch,
	// never trust.
	RevocationVersions *RevocationVersions
	// UpdateHint, when present, is an advisory signed-update
	// hint (amendment F): at most a clamped fetch-and-verify
	// attempt. It carries no URL.
	UpdateHint *UpdateHint
	// EventsV1 is the issue #68 amended pin A server opt-in:
	// true exactly when the optional events_v1 response field
	// is present and true. Absent or false means the server
	// has not opted in to POST /v1/events; delivery pauses and
	// the agent announces no checks/events capabilities. The
	// field grants no authority: catalogue and policy gates
	// for checks are unchanged.
	EventsV1 bool
	// OperationsV1 is the phase-4B (issue #69 amendment A)
	// server opt-in, an exact mirror of EventsV1: true
	// exactly when the optional operations_v1 response field
	// is present and true. Absent or false means no opt-in;
	// any other JSON type rejects the whole response. The
	// string operations.v1 is only the capability the agent
	// announces after opt-in, never a response-field value.
	OperationsV1 bool
}

// UpdateHint is the validated optional update_hint response
// object: exactly build_number and manifest_sha256.
type UpdateHint struct {
	BuildNumber    uint64
	ManifestSHA256 string
}

// HeartbeatResult is one successful exchange: the validated
// response plus the derived scheduling/skew values.
type HeartbeatResult struct {
	Response         HeartbeatResponse
	ClockSkewSeconds int64         // server_time minus local time
	SkewDegraded     bool          // |skew| beyond 300s
	EffectiveDelay   time.Duration // hint clamped, or configured interval; pre-jitter
}

// ClampHintSeconds clamps a present next_heartbeat_seconds hint to
// the pinned 30..300 second bounds. Negative hints never reach
// this function: they are protocol violations.
func ClampHintSeconds(hint int64) time.Duration {
	if hint < minHintSeconds {
		return minHintSeconds * time.Second
	}
	if hint > maxHintSeconds {
		return maxHintSeconds * time.Second
	}
	return time.Duration(hint) * time.Second
}

// Heartbeat performs one heartbeat exchange. startedAt is the
// serve process start (monotonic reading included); uptime is
// measured from it and can never be negative. configuredInterval
// is the fallback delay when the response carries no hint. The
// request deadline is the client's configured timeout (the caller
// context bounds it further, never loosens it).
func (c *Client) Heartbeat(ctx context.Context, provider StatusProvider, startedAt time.Time, configuredInterval time.Duration) (HeartbeatResult, error) {
	if provider == nil {
		return HeartbeatResult{}, errors.New("transport: status provider is nil")
	}
	now := c.now()
	uptime := int64(time.Since(startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	completed, rejected, failed := provider.JobCounters()
	capabilities := []string{"heartbeat.v1"}
	if advertised, ok := provider.(interface{ OperatorAuthorisationAdvertised() bool }); ok && advertised.OperatorAuthorisationAdvertised() {
		capabilities = append(capabilities, "operator-authorisation.v1")
	}
	// Amendment H: renewal.v1 and trust-rotation.v1 are
	// advertised unconditionally once this issue ships.
	// Issue #45 amendment H adds revocation.v1 likewise.
	capabilities = append(capabilities, "renewal.v1", "trust-rotation.v1", "revocation.v1", "signed-update.v1")
	// Issue #68 amended pin A: checks.v1/events.v1 are announced
	// only after the server opted in (provider reports the
	// opt-in recorded from a previous response). Before opt-in
	// the request stays byte-identical to the pre-issue shape.
	if advertised, ok := provider.(checksEventsAdvertisedProvider); ok && advertised.ChecksEventsAdvertised() {
		capabilities = append(capabilities, "checks.v1", "events.v1")
	}
	// Issue #69 amendment A: operations.v1 and the operations
	// counters appear only after the server opted in via
	// operations_v1 (recorded from a previous response).
	// Before opt-in neither appears.
	var operationsCounters *operationsBody
	if opsProvider, ok := provider.(operationsProvider); ok && opsProvider.OperationsAdvertised() {
		capabilities = append(capabilities, "operations.v1")
		active, unacked := opsProvider.OperationsCounters()
		if active < 0 {
			active = 0
		}
		if unacked < 0 {
			unacked = 0
		}
		if active > 64 {
			active = 64
		}
		if unacked > 64 {
			unacked = 64
		}
		operationsCounters = &operationsBody{Active: active, UnackedTerminal: unacked}
	}
	var bundleVersions TrustBundleVersions
	if versions, ok := provider.(trustBundleVersionProvider); ok {
		bundleVersions = versions.TrustBundleVersions()
	}
	var revocationVersions RevocationVersions
	if versions, ok := provider.(revocationVersionProvider); ok {
		revocationVersions = versions.RevocationVersions()
	}
	var agentBuild uint64
	if provider2, ok := provider.(updateBuildProvider); ok {
		agentBuild = provider2.AgentBuildNumber()
	}
	updateOutcome := UpdateOutcomeNone
	if provider2, ok := provider.(updateOutcomeProvider); ok {
		if v := provider2.UpdateOutcome(); validUpdateOutcome(v) {
			updateOutcome = v
		}
	}
	capabilities = commandCapabilities(capabilities, runtime.GOOS, runtime.GOARCH, catalogue.ProductionContracts())
	body, err := json.Marshal(heartbeatRequestBody{
		ProtocolVersion:  "1",
		MachineID:        c.machineID,
		AgentVersion:     buildinfo.Version,
		CatalogueVersion: provider.CatalogueVersion(),
		UptimeSeconds:    uptime,
		Jobs: heartbeatJobs{
			CompletedTotal: completed,
			RejectedTotal:  rejected,
			FailedTotal:    failed,
		},
		Capabilities:        capabilities,
		TrustBundleVersions: bundleVersions.body(),
		RevocationVersions:  revocationVersionsBody(revocationVersions.body()),
		AgentBuildNumber:    agentBuild,
		UpdateOutcome:       updateOutcome,
		SentAt:              now.UTC().Truncate(time.Second).Format(time.RFC3339),
		Operations:          operationsCounters,
	})
	if err != nil || len(body) > maxHeartbeatRequestBytes {
		return HeartbeatResult{}, transportError("request-marshal", 0, 0, errors.New("transport: heartbeat request cannot be built"))
	}

	res, err := c.Do(ctx, Call{
		Method:      http.MethodPost,
		Path:        "/v1/heartbeat",
		Body:        body,
		RequestCap:  maxHeartbeatRequestBytes,
		ResponseCap: maxHeartbeatResponseBytes,
	})
	if err != nil {
		return HeartbeatResult{}, err
	}
	if err := classifyStatus(res.StatusCode, res.Header.Get("Retry-After")); err != nil {
		return HeartbeatResult{}, err
	}
	if !validResponseContentType(res.Header.Get("Content-Type")) {
		return HeartbeatResult{}, protocolError("content-type", errors.New("transport: heartbeat response content type is not application/json"))
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return HeartbeatResult{}, protocolError("content-encoding", errors.New("transport: heartbeat response has an unsupported content encoding"))
	}
	parsed, err := parseHeartbeatResponse(res.Body)
	if err != nil {
		return HeartbeatResult{}, err
	}

	// Skew is recorded against the local clock now. server_time is
	// never used for certificate validation, job expiry or clock
	// adjustment — only this degraded-status signal.
	finishedAt := c.now()
	skew := parsed.ServerTime.Sub(finishedAt)
	skewSeconds := int64(skew.Seconds())
	delay := configuredInterval
	if delay <= 0 {
		delay = defaultHeartbeatSecs * time.Second
	}
	if parsed.NextHeartbeatSeconds != nil {
		delay = ClampHintSeconds(*parsed.NextHeartbeatSeconds)
	}
	return HeartbeatResult{
		Response:         parsed,
		ClockSkewSeconds: skewSeconds,
		SkewDegraded:     skewSeconds > degradedSkewSeconds || skewSeconds < -degradedSkewSeconds,
		EffectiveDelay:   delay,
	}, nil
}

var heartbeatResponseFields = map[string]bool{
	"protocol_version":       true,
	"server_time":            true,
	"next_heartbeat_seconds": true,
	"catalogue_version":      true,
	"jobs_available":         true,
	"trust_bundle_versions":  true,
	"revocation_versions":    true,
	"update_hint":            true,
	"events_v1":              true,
	"operations_v1":          true,
}

var updateHintFields = map[string]bool{
	"build_number":    true,
	"manifest_sha256": true,
}

var trustBundleVersionsFields = map[string]bool{
	"catalogue":   true,
	"job_signing": true,
	"operator":    true,
	"update":      true,
	"ca":          true,
}

// parseHeartbeatResponse strictly decodes a heartbeat response:
// unknown fields, duplicate keys, trailing data, wrong types,
// null required fields, non-integer or negative hints and any
// protocol_version other than "1" are protocol violations. Partial
// acceptance is forbidden: any defect rejects the whole response.
func parseHeartbeatResponse(data []byte) (HeartbeatResponse, error) {
	violation := func(detail string) error {
		return protocolError(detail, fmt.Errorf("transport: invalid heartbeat response (%s)", detail))
	}
	if !utf8.Valid(data) {
		return HeartbeatResponse{}, violation("invalid-utf8")
	}
	fields, ok := strictObject(data, heartbeatResponseFields)
	if !ok {
		return HeartbeatResponse{}, violation("malformed-json")
	}
	protocolVersion, ok := strictStringField(fields["protocol_version"])
	if !ok || protocolVersion != "1" {
		return HeartbeatResponse{}, violation("protocol-version")
	}
	serverTimeText, ok := strictStringField(fields["server_time"])
	if !ok {
		return HeartbeatResponse{}, violation("server-time-type")
	}
	serverTime, ok := parseStrictUTC(serverTimeText)
	if !ok {
		return HeartbeatResponse{}, violation("server-time-format")
	}
	out := HeartbeatResponse{ServerTime: serverTime}

	if raw, present := fields["next_heartbeat_seconds"]; present {
		hint, ok := strictInt64Field(raw)
		if !ok {
			return HeartbeatResponse{}, violation("hint-non-integer")
		}
		if hint < 0 {
			return HeartbeatResponse{}, violation("hint-negative")
		}
		out.NextHeartbeatSeconds = &hint
	}
	if raw, present := fields["catalogue_version"]; present {
		version, ok := strictUint64Field(raw)
		if !ok {
			return HeartbeatResponse{}, violation("catalogue-version")
		}
		out.CatalogueVersion = &version
	}
	if raw, present := fields["jobs_available"]; present {
		available, ok := strictBoolField(raw)
		if !ok {
			return HeartbeatResponse{}, violation("jobs-available-type")
		}
		out.JobsAvailable = available
	}
	if raw, present := fields["trust_bundle_versions"]; present {
		versions, ok := parseTrustBundleVersions(raw)
		if !ok {
			return HeartbeatResponse{}, violation("trust-bundle-versions")
		}
		out.TrustBundleVersions = &versions
	}
	if raw, present := fields["revocation_versions"]; present {
		versions, ok := parseTrustBundleVersions(raw)
		if !ok {
			return HeartbeatResponse{}, violation("revocation-versions")
		}
		rv := RevocationVersions(versions)
		out.RevocationVersions = &rv
	}
	if raw, present := fields["update_hint"]; present {
		hint, ok := parseUpdateHint(raw)
		if !ok {
			return HeartbeatResponse{}, violation("update-hint")
		}
		out.UpdateHint = &hint
	}
	if raw, present := fields["events_v1"]; present {
		optIn, ok := strictBoolField(raw)
		if !ok {
			return HeartbeatResponse{}, violation("events-v1-type")
		}
		out.EventsV1 = optIn
	}
	if raw, present := fields["operations_v1"]; present {
		optIn, ok := strictBoolField(raw)
		if !ok {
			return HeartbeatResponse{}, violation("operations-v1-type")
		}
		out.OperationsV1 = optIn
	}
	return out, nil
}

// parseUpdateHint strictly decodes the amendment F hint
// object: exact field set, build integer 1..999999999, and a
// 64-lowercase-hex manifest hash. Any defect (including a
// null hint) is a whole-response protocol violation.
func parseUpdateHint(raw json.RawMessage) (UpdateHint, bool) {
	fields, ok := strictObject(raw, updateHintFields)
	if !ok || len(fields) != len(updateHintFields) {
		return UpdateHint{}, false
	}
	build, ok1 := strictUint64Field(fields["build_number"])
	hash, ok2 := strictStringField(fields["manifest_sha256"])
	if !ok1 || !ok2 || build < 1 || build > 999999999 || !isLowerHex64(hash) {
		return UpdateHint{}, false
	}
	return UpdateHint{BuildNumber: build, ManifestSHA256: hash}, true
}

// parseTrustBundleVersions strictly decodes the amendment H
// hint object: exact field set, unsigned integers, no
// nulls. Any defect is a whole-response protocol violation
// in the caller, never a partial acceptance.
func parseTrustBundleVersions(raw json.RawMessage) (TrustBundleVersions, bool) {
	fields, ok := strictObject(raw, trustBundleVersionsFields)
	if !ok || len(fields) != len(trustBundleVersionsFields) {
		return TrustBundleVersions{}, false
	}
	get := func(name string) (uint64, bool) {
		return strictUint64Field(fields[name])
	}
	var out TrustBundleVersions
	var ok1 bool
	if out.Catalogue, ok1 = get("catalogue"); !ok1 {
		return TrustBundleVersions{}, false
	}
	if out.JobSigning, ok1 = get("job_signing"); !ok1 {
		return TrustBundleVersions{}, false
	}
	if out.Operator, ok1 = get("operator"); !ok1 {
		return TrustBundleVersions{}, false
	}
	if out.Update, ok1 = get("update"); !ok1 {
		return TrustBundleVersions{}, false
	}
	if out.CA, ok1 = get("ca"); !ok1 {
		return TrustBundleVersions{}, false
	}
	return out, true
}

// strictObject decodes data as one JSON object with duplicate-key
// rejection, unknown-field rejection (against allowed), and
// trailing-data rejection. Values are returned raw.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

// strictStringField reports whether raw is a JSON string and
// returns its decoded value. Numbers, booleans and null reject.
func strictStringField(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// strictInt64Field reports whether raw is a plain-syntax JSON
// integer (-?(0|[1-9][0-9]*)) fitting int64. Floats, exponent
// forms, quoted numbers and null reject.
func strictInt64Field(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isPlainIntegerSyntax(text) {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// strictUint64Field is strictInt64Field for non-negative values.
func strictUint64Field(raw json.RawMessage) (uint64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isPlainIntegerSyntax(text) {
		return 0, false
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func strictBoolField(raw json.RawMessage) (bool, bool) {
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

// isPlainIntegerSyntax reports whether s matches
// ^-?(0|[1-9][0-9]*)$.
func isPlainIntegerSyntax(s string) bool {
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

// commandCapabilities adds the platform, architecture and compiled
// command capabilities and returns the list sorted. They describe the
// binary only and never authorise anything.
func commandCapabilities(base []string, goos, goarch string, contracts *catalogue.Contracts) []string {
	out := slices.Clone(base)
	if goos == "linux" || goos == "windows" {
		out = append(out, "platform."+goos)
		for _, id := range contracts.IDs() {
			contract, ok := contracts.Lookup(id)
			if ok && slices.Contains(contract.Platforms, goos) {
				out = append(out, fmt.Sprintf("command.%s.v%d", id, contract.SchemaVersion))
			}
		}
	}
	if goarch == "amd64" || goarch == "arm64" {
		out = append(out, "arch."+goarch)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
