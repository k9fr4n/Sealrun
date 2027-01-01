// Package securityposture implements the native read-only
// security.posture command: seven normalised protection
// checks plus a local administrator count, each mapped
// only from evidence the platform sources actually state.
// Unknown is always preferred to false certainty: a check
// whose source cannot be read unprivileged reports
// unknown with a named reason, never a guessed enabled.
// The command never changes any protection, never lists
// rules, names, keys or identifiers, and never contacts
// the privileged helper.
package securityposture

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion     = 1
	outputCapBytes    = 65536
	maxProductName    = 256
	maxProductVersion = 128
)

// Check names in schema order.
const (
	checkFirewall   = "firewall"
	checkRealtime   = "realtime_protection"
	checkAntivirus  = "antivirus"
	checkEncryption = "disk_encryption_system_volume"
	checkSecureBoot = "secure_boot"
	checkTPM        = "tpm"
	checkReboot     = "reboot_pending"
)

// Check states.
const (
	stateEnabled       = "enabled"
	stateDisabled      = "disabled"
	stateUnknown       = "unknown"
	stateNotApplicable = "not_applicable"
)

// Check is one posture check object. Field order is the
// pinned JSON order; exactly these five fields are emitted.
type Check struct {
	State                string  `json:"state"`
	DetailCode           *string `json:"detail_code"`
	ProductName          *string `json:"product_name"`
	ProductVersion       *string `json:"product_version"`
	SignaturesAgeSeconds *int64  `json:"signatures_age_seconds"`
}

// Checks is the checks object with exactly the seven
// pinned keys in schema order.
type Checks struct {
	Firewall                   Check `json:"firewall"`
	RealtimeProtection         Check `json:"realtime_protection"`
	Antivirus                  Check `json:"antivirus"`
	DiskEncryptionSystemVolume Check `json:"disk_encryption_system_volume"`
	SecureBoot                 Check `json:"secure_boot"`
	TPM                        Check `json:"tpm"`
	RebootPending              Check `json:"reboot_pending"`
}

// Data is the security.posture result.
type Data struct {
	datacontract.Envelope
	Checks          Checks `json:"checks"`
	LocalAdminCount *int   `json:"local_admin_count"`
}

// checkResult is one check in platform-neutral form,
// before rendering. reason explains an unknown state;
// detail is the closed-vocabulary detail code or "".
type checkResult struct {
	state  string
	detail string
	reason datacontract.Reason

	productName    string
	productKnown   bool
	productVersion string
	versionKnown   bool

	sigTime       time.Time
	sigKnown      bool
	sigUnreadable bool
}

// backendResult is one backend collection outcome. An
// error return means the deadline passed before any
// collection could be represented (wholesale timeout) or
// the machinery failed; a result with timedOut set is
// rendered as a partial instead.
type backendResult struct {
	checks      [7]checkResult
	adminCount  *int
	adminReason datacontract.Reason
	timedOut    bool
}

// requestOptions carries the product-name switch.
type requestOptions struct {
	includeProductNames bool
}

// Backend is the platform source.
type Backend interface {
	List(ctx context.Context, parent context.Context, opts requestOptions) (backendResult, error)
}

// Command is the security.posture implementation. The
// mutex serialises backend access.
type Command struct {
	backend Backend
	mu      sync.Mutex
	now     func() time.Time
}

// New returns the command wired for the host platform.
func New() *Command {
	return &Command{backend: hostBackend(), now: time.Now}
}

func newCommand(backend Backend, now func() time.Time) *Command {
	if now == nil {
		now = time.Now
	}
	return &Command{backend: backend, now: now}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.SecurityPostureCommandID }

func parametersInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
}

func executionFailed() error {
	return rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}

// strictObject decodes exactly one JSON object, rejecting
// duplicate keys and trailing data.
func strictObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, parametersInvalid()
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, parametersInvalid()
		}
		if _, dup := fields[key]; dup {
			return nil, parametersInvalid()
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, parametersInvalid()
	}
	return fields, nil
}

// boolField reads a strict boolean field: only the literals
// true and false are accepted, with no coercion.
func boolField(fields map[string]json.RawMessage, name string) (bool, bool, error) {
	raw, present := fields[name]
	if !present {
		return false, false, nil
	}
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	}
	return false, true, parametersInvalid()
}

type listParams struct {
	includeProductNames bool
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{includeProductNames: true}
	for name := range fields {
		if name != "include_product_names" {
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := boolField(fields, "include_product_names"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeProductNames = value
	}
	return params, nil
}

// internalDeadline derives the backend collection
// deadline from the parent deadline: the parent expiry
// minus a render reserve (10% of the remaining time,
// clamped to [5ms, 5s] and at most half the remainder),
// mirroring updates.pending.
func internalDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := parent.Deadline()
	if !ok {
		return parent, func() {}
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return parent, func() {}
	}
	reserve := remaining / 10
	if reserve > 5*time.Second {
		reserve = 5 * time.Second
	}
	if reserve < 5*time.Millisecond {
		reserve = 5 * time.Millisecond
	}
	if reserve > remaining/2 {
		reserve = remaining / 2
	}
	return context.WithDeadline(parent, deadline.Add(-reserve))
}

// Execute runs the command. Parameter validation happens
// before any backend call. collected_at is captured after
// the single-flight lock, immediately before collection.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	params, err := parseListParams(raw)
	if err != nil {
		return nil, err
	}
	if c == nil || c.backend == nil {
		return nil, executionFailed()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	c.mu.Lock()
	collectedAt := c.now()
	result, backendErr := c.backend.List(backendCtx, ctx, requestOptions(params))
	c.mu.Unlock()
	if backendErr != nil {
		if result.timedOut && ctx.Err() == nil {
			return c.render(params, result, collectedAt)
		}
		return nil, backendErr
	}
	if result.timedOut && ctx.Err() != nil {
		// The parent deadline itself expired: wholesale
		// timeout, as the runner would discard the result.
		return nil, ctx.Err()
	}
	return c.render(params, result, collectedAt)
}

var checkNames = [7]string{
	checkFirewall, checkRealtime, checkAntivirus, checkEncryption,
	checkSecureBoot, checkTPM, checkReboot,
}

// detailCodes is the closed per-check detail vocabulary.
var detailCodes = map[string]map[string]bool{
	checkFirewall:   {"profile_disabled": true, "framework_inactive": true},
	checkRealtime:   {"no_product_registered": true, "no_platform_concept": true},
	checkAntivirus:  {"signatures_stale": true, "product_inactive": true},
	checkEncryption: {"protection_off": true},
	checkSecureBoot: {"legacy_bios": true},
	checkTPM:        {"present_not_ready": true, "not_present": true},
	checkReboot:     {"reboot_required": true},
}

func validDetail(checkName, detail string) bool {
	return detailCodes[checkName][detail]
}

func (c *Command) render(params listParams, result backendResult, collectedAt time.Time) (any, error) {
	var unavailable []datacontract.Unavailable
	checks := make([]Check, 7)
	for i, name := range checkNames {
		res := result.checks[i]
		check := Check{State: normaliseState(res.state)}
		if res.state == stateUnknown || check.State == stateUnknown {
			reason := res.reason
			if reason == "" {
				reason = datacontract.ReasonSourceUnavailable
			}
			if res.timedOutUnknown() {
				reason = datacontract.ReasonTimeout
			}
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "checks." + name, Reason: reason})
		}
		if validDetail(name, res.detail) {
			d := res.detail
			check.DetailCode = &d
		}
		checks[i] = check
	}

	// Product fields: antivirus and realtime only, and only
	// when requested. Suppression nulls them with no entry;
	// the backend was also told not to read them.
	for _, idx := range []int{1, 2} {
		res := result.checks[idx]
		if !params.includeProductNames {
			continue
		}
		if res.productKnown {
			name := cleanProductString(res.productName, maxProductName,
				"checks."+checkNames[idx]+".product_name", &unavailable)
			checks[idx].ProductName = &name
		}
		if res.versionKnown {
			version := cleanProductString(res.productVersion, maxProductVersion,
				"checks."+checkNames[idx]+".product_version", &unavailable)
			checks[idx].ProductVersion = &version
		}
	}

	// Signature age: antivirus only, computed against
	// collected_at even when product names are suppressed.
	av := result.checks[2]
	if av.sigKnown {
		age, _ := signatureAgeSeconds(collectedAt, av.sigTime)
		checks[2].SignaturesAgeSeconds = &age
	} else if av.sigUnreadable {
		unavailable = append(unavailable, datacontract.Unavailable{
			Field: "checks.antivirus.signatures_age_seconds", Reason: datacontract.ReasonSourceUnavailable})
	}

	data := Data{
		Envelope: datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable),
		Checks: Checks{
			Firewall:                   checks[0],
			RealtimeProtection:         checks[1],
			Antivirus:                  checks[2],
			DiskEncryptionSystemVolume: checks[3],
			SecureBoot:                 checks[4],
			TPM:                        checks[5],
			RebootPending:              checks[6],
		},
		LocalAdminCount: result.adminCount,
	}
	if result.adminCount == nil {
		reason := result.adminReason
		if reason == "" {
			reason = datacontract.ReasonSourceUnavailable
		}
		// Rebuild the envelope with the admin entry included
		// exactly once alongside the check entries.
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "local_admin_count", Reason: reason})
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, executionFailed()
	}
	if len(serialised) > outputCapBytes {
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

func (r checkResult) timedOutUnknown() bool {
	return r.reason == datacontract.ReasonTimeout
}

func normaliseState(state string) string {
	switch state {
	case stateEnabled, stateDisabled, stateNotApplicable:
		return state
	}
	return stateUnknown
}

func cleanProductString(value string, maxBytes int, field string, unavailable *[]datacontract.Unavailable) string {
	value = sanitiseText(value)
	if len(value) > maxBytes {
		*unavailable = append(*unavailable,
			datacontract.Unavailable{Field: field, Reason: datacontract.ReasonTruncated})
		value = truncateUTF8Bytes(value, maxBytes)
	}
	return value
}

// sanitiseText replaces control characters (and invalid
// UTF-8, which decodes as U+FFFD) with '?'.
func sanitiseText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == utf8.RuneError || unicode.IsControl(r) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// truncateUTF8Bytes truncates to at most maxBytes bytes on
// a UTF-8 boundary.
func truncateUTF8Bytes(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	cut := text[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func unknownCheck(reason datacontract.Reason) checkResult {
	return checkResult{state: stateUnknown, reason: reason}
}
