// Package serviceinventory implements the native read-only
// service.list and service.status commands: a bounded view of
// services and their states. No service is ever started,
// stopped or otherwise changed, no command line, account,
// environment, dependency, description or display name is read,
// and the privileged helper is never contacted. Both commands
// share one backend instance behind a mutex, so at most one
// inventory execution runs at a time. The rendering and mapping
// carry no build tag so both CI systems test them; the per-OS
// files only wire the native read-only sources.
package serviceinventory

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion      = 1
	maxServices        = 10000
	maxNativeState     = 64
	listOutputCapBytes = 131072
	statusOutputCap    = 16384
	maxCursorChars     = 512
)

// Normalised states and start modes (closed sets).
const (
	stateRunning  = "running"
	stateStopped  = "stopped"
	stateStarting = "starting"
	stateStopping = "stopping"
	stateFailed   = "failed"
	stateUnknown  = "unknown"

	startAutomatic = "automatic"
	startManual    = "manual"
	startDisabled  = "disabled"
	startMasked    = "masked"
	startUnknown   = "unknown"
)

// Item is one service.list entry. Field order is the pinned
// JSON order.
type Item struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	StartMode   string `json:"start_mode"`
	NativeState string `json:"native_state"`
}

// ListData is the service.list result.
type ListData struct {
	datacontract.Envelope
	Items []Item            `json:"items"`
	Page  datacontract.Page `json:"page"`
}

// Service is the service.status result object.
type Service struct {
	Name        string  `json:"name"`
	State       string  `json:"state"`
	StartMode   string  `json:"start_mode"`
	NativeState string  `json:"native_state"`
	MainPID     *uint64 `json:"main_pid"`
	ExitCode    *uint64 `json:"exit_code"`
	StateSince  *string `json:"state_since"`
}

// StatusData is the service.status result. Service is nil when
// the named service was not found or could not be read due to
// permission.
type StatusData struct {
	datacontract.Envelope
	Service *Service `json:"service"`
}

// record is one service in raw native form, before mapping.
// Platform-irrelevant fields stay zero. The description and
// display-name strings of a source are parsed past and never
// stored here.
type record struct {
	name string

	// Linux systemd tokens.
	activeState, subState, unitFileState string
	// nativeUnknown marks a Linux unit-file-only record whose
	// loaded state cannot be determined: the pinned native
	// token is the single word "unknown".
	nativeUnknown       bool
	unitFileKnown       bool
	mainPIDKnown        bool
	mainPID             uint64
	execKnown           bool
	execMainStatus      int64
	activeEnterKnown    bool
	activeEnterMicros   int64
	inactiveEnterKnown  bool
	inactiveEnterMicros int64

	// Windows SCM values.
	winCurrentState uint32
	win32ExitCode   uint32
	winProcessID    uint32
	winStartType    uint32
	winStartKnown   bool

	// startModeReason degrades the start mode: it is set when
	// the start-mode source could not be read (never for a
	// known value such as "transient").
	startModeReason datacontract.Reason
}

// statusOutcome is the one-service query result kind.
type statusOutcome int

const (
	statusFound statusOutcome = iota
	statusNotFound
	statusPermissionDenied
)

// Backend is the platform source. An error from List or Status
// means the source failed wholesale; single-service absence or
// denial is reported through the outcome instead.
type Backend interface {
	List(ctx context.Context) ([]record, []datacontract.Unavailable, error)
	Status(ctx context.Context, name string) (record, statusOutcome, error)
}

// Inventory is the shared implementation of both commands. The
// mutex serialises backend access across both.
type Inventory struct {
	platform string
	backend  Backend
	mu       sync.Mutex
	now      func() time.Time
}

// New returns the inventory wired for the host platform.
func New() *Inventory {
	platform, backend := hostBackend()
	return &Inventory{platform: platform, backend: backend, now: time.Now}
}

func newInventory(platform string, backend Backend, now func() time.Time) *Inventory {
	if now == nil {
		now = time.Now
	}
	return &Inventory{platform: platform, backend: backend, now: now}
}

// Command is one of the two inventory commands over a shared
// Inventory.
type Command struct {
	inv *Inventory
	id  string
}

// ListCommand returns the service.list command.
func (inv *Inventory) ListCommand() *Command {
	return &Command{inv: inv, id: catalogue.ServiceListCommandID}
}

// StatusCommand returns the service.status command.
func (inv *Inventory) StatusCommand() *Command {
	return &Command{inv: inv, id: catalogue.ServiceStatusCommandID}
}

// ID returns the command identifier.
func (c *Command) ID() string { return c.id }

func parametersInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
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

func stringField(fields map[string]json.RawMessage, name string) (string, bool, error) {
	raw, present := fields[name]
	if !present {
		return "", false, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return "", true, parametersInvalid()
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, parametersInvalid()
	}
	return value, true, nil
}

// integerField reads a strict plain-integer JSON value: no
// fraction, exponent, sign-plus or leading zeros.
func integerField(raw json.RawMessage) (int64, error) {
	text := strings.TrimSpace(string(raw))
	if !plainIntegerSyntax(text) {
		return 0, parametersInvalid()
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, parametersInvalid()
	}
	return value, nil
}

func plainIntegerSyntax(text string) bool {
	if text == "" {
		return false
	}
	start := 0
	if text[0] == '-' {
		start = 1
	}
	if start == len(text) {
		return false
	}
	if len(text)-start > 1 && text[start] == '0' {
		return false
	}
	for i := start; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

type listParams struct {
	state  string
	limit  int
	cursor string
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{state: "all", limit: datacontract.DefaultLimit, cursor: ""}
	for name := range fields {
		switch name {
		case "state", "limit", "cursor":
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := stringField(fields, "state"); err != nil {
		return listParams{}, err
	} else if present {
		switch value {
		case "all", stateRunning, stateStopped, stateFailed, stateUnknown:
			params.state = value
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if rawLimit, present := fields["limit"]; present {
		value, err := integerField(rawLimit)
		if err != nil || value < 1 || value > datacontract.MaxLimit {
			return listParams{}, parametersInvalid()
		}
		params.limit = int(value)
	}
	if value, present, err := stringField(fields, "cursor"); err != nil {
		return listParams{}, err
	} else if present {
		if utf8.RuneCountInString(value) > maxCursorChars {
			return listParams{}, parametersInvalid()
		}
		params.cursor = value
	}
	return params, nil
}

func parseStatusParams(raw json.RawMessage) (string, error) {
	fields, err := strictObject(raw)
	if err != nil || len(fields) != 1 {
		return "", parametersInvalid()
	}
	name, present, err := stringField(fields, "service_name")
	if err != nil || !present || !helperipc.ServiceNameValid(name) {
		return "", parametersInvalid()
	}
	return name, nil
}

// Execute runs the command. Parameter validation happens
// before any backend call.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	if c.inv == nil {
		return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
	if c.id == catalogue.ServiceStatusCommandID {
		return c.executeStatus(ctx, raw)
	}
	return c.executeList(ctx, raw)
}

func (c *Command) executeList(ctx context.Context, raw json.RawMessage) (any, error) {
	params, err := parseListParams(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	failed := rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	if c.inv.backend == nil {
		return nil, failed
	}
	c.inv.mu.Lock()
	records, aggregated, backendErr := c.inv.backend.List(ctx)
	c.inv.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if backendErr != nil {
		return nil, failed
	}
	data, err := c.inv.renderList(params, records, aggregated)
	if err != nil {
		return nil, err
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, failed
	}
	if len(serialised) > listOutputCapBytes {
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

func (c *Command) executeStatus(ctx context.Context, raw json.RawMessage) (any, error) {
	name, err := parseStatusParams(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	failed := rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	if c.inv.backend == nil {
		return nil, failed
	}
	c.inv.mu.Lock()
	rec, outcome, backendErr := c.inv.backend.Status(ctx, name)
	c.inv.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if backendErr != nil {
		return nil, failed
	}
	data := c.inv.renderStatus(name, rec, outcome)
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, failed
	}
	if len(serialised) > statusOutputCap {
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

func (inv *Inventory) renderList(params listParams, records []record, aggregated []datacontract.Unavailable) (ListData, error) {
	unavailable := append([]datacontract.Unavailable{}, aggregated...)
	if len(records) > maxServices {
		records = records[:maxServices]
		unavailable = append(unavailable, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	items := make([]Item, 0, len(records))
	for _, rec := range records {
		if !helperipc.ServiceNameValid(rec.name) {
			unavailable = append(unavailable, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
			continue
		}
		mapped := mapRecord(rec, inv.platform)
		for _, entry := range mapped.entries {
			unavailable = append(unavailable, datacontract.Unavailable{
				Field:  "items." + entry.suffix,
				Reason: entry.reason,
			})
		}
		items = append(items, Item{
			Name:        rec.name,
			State:       mapped.state,
			StartMode:   mapped.startMode,
			NativeState: mapped.nativeState,
		})
	}
	slices.SortStableFunc(items, func(a, b Item) int { return cmp.Compare(a.Name, b.Name) })
	items = slices.CompactFunc(items, func(a, b Item) bool { return a.Name == b.Name })
	if params.state != "all" {
		filtered := make([]Item, 0, len(items))
		for _, item := range items {
			if item.State == params.state {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}
	effective, err := json.Marshal(struct {
		State  string `json:"state"`
		Limit  int    `json:"limit"`
		Cursor string `json:"cursor"`
	}{params.state, params.limit, params.cursor})
	if err != nil {
		return ListData{}, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
	digest, err := datacontract.FilterSHA256(effective)
	if err != nil {
		return ListData{}, err
	}
	binding := datacontract.CursorBinding{
		Command:       catalogue.ServiceListCommandID,
		SchemaVersion: schemaVersion,
		FilterSHA256:  digest,
	}
	pageItems, page, err := datacontract.Paginate(items, params.limit, params.cursor, binding,
		func(item Item) string { return item.Name }, helperipc.ServiceNameValid)
	if err != nil {
		return ListData{}, err
	}
	return ListData{
		Envelope: datacontract.NewEnvelope(schemaVersion, inv.now(), unavailable),
		Items:    pageItems,
		Page:     page,
	}, nil
}

func (inv *Inventory) renderStatus(name string, rec record, outcome statusOutcome) StatusData {
	switch outcome {
	case statusNotFound:
		return StatusData{
			Envelope: datacontract.NewEnvelope(schemaVersion, inv.now(), []datacontract.Unavailable{
				{Field: "service", Reason: datacontract.ReasonNotFound},
			}),
		}
	case statusPermissionDenied:
		return StatusData{
			Envelope: datacontract.NewEnvelope(schemaVersion, inv.now(), []datacontract.Unavailable{
				{Field: "service", Reason: datacontract.ReasonPermissionDenied},
			}),
		}
	}
	mapped := mapRecord(rec, inv.platform)
	unavailable := make([]datacontract.Unavailable, 0, len(mapped.entries)+3)
	for _, entry := range mapped.entries {
		unavailable = append(unavailable, datacontract.Unavailable{
			Field:  "service." + entry.suffix,
			Reason: entry.reason,
		})
	}
	service := &Service{
		Name:        name,
		State:       mapped.state,
		StartMode:   mapped.startMode,
		NativeState: mapped.nativeState,
	}
	unavailable = append(unavailable, inv.mainPID(rec, mapped.state, service)...)
	unavailable = append(unavailable, inv.exitCode(rec, mapped.state, service)...)
	unavailable = append(unavailable, inv.stateSince(rec, service)...)
	return StatusData{
		Envelope: datacontract.NewEnvelope(schemaVersion, inv.now(), unavailable),
		Service:  service,
	}
}

// mainPID fills MainPID. A reported 0 (or an unread MainPID) on
// a running service is unknown-and-reported; on a transitional
// service it is a plain null; on stopped, failed or unknown
// services there is known to be no main process to report.
func (inv *Inventory) mainPID(rec record, state string, service *Service) []datacontract.Unavailable {
	if inv.platform == "windows" {
		if rec.winProcessID > 0 {
			pid := uint64(rec.winProcessID)
			service.MainPID = &pid
			return nil
		}
	} else if rec.mainPIDKnown && rec.mainPID > 0 {
		pid := rec.mainPID
		service.MainPID = &pid
		return nil
	}
	if state == stateRunning {
		return []datacontract.Unavailable{{Field: "service.main_pid", Reason: datacontract.ReasonSourceUnavailable}}
	}
	return nil
}

// exitCode fills ExitCode per the pinned per-state rules. The
// Windows service-specific code is never substituted: the 1064
// case yields null with source_unavailable.
func (inv *Inventory) exitCode(rec record, state string, service *Service) []datacontract.Unavailable {
	unavailable := []datacontract.Unavailable{{Field: "service.exit_code", Reason: datacontract.ReasonSourceUnavailable}}
	if inv.platform == "windows" {
		if rec.winCurrentState != winServiceStopped {
			return nil
		}
		if rec.win32ExitCode == winErrorServiceSpecific {
			return unavailable
		}
		code := uint64(rec.win32ExitCode)
		service.ExitCode = &code
		return nil
	}
	if state != stateStopped && state != stateFailed {
		return nil
	}
	if !rec.execKnown || rec.execMainStatus < 0 || rec.execMainStatus > 4294967295 {
		return unavailable
	}
	code := uint64(rec.execMainStatus)
	service.ExitCode = &code
	return nil
}

// stateSince fills StateSince. Linux converts the pinned
// entry timestamp for the current active state; Windows has no
// trustworthy state-entry time through query APIs, so it is
// always null with not_supported.
func (inv *Inventory) stateSince(rec record, service *Service) []datacontract.Unavailable {
	if inv.platform == "windows" {
		return []datacontract.Unavailable{{Field: "service.state_since", Reason: datacontract.ReasonNotSupported}}
	}
	unavailable := []datacontract.Unavailable{{Field: "service.state_since", Reason: datacontract.ReasonSourceUnavailable}}
	var micros int64
	var known bool
	switch rec.activeState {
	case "active", "failed":
		micros, known = rec.activeEnterMicros, rec.activeEnterKnown
	case "inactive":
		micros, known = rec.inactiveEnterMicros, rec.inactiveEnterKnown
	}
	if !known || micros <= 0 {
		return unavailable
	}
	stamp := time.Unix(micros/1000000, (micros%1000000)*1000).UTC().Format(time.RFC3339)
	service.StateSince = &stamp
	return nil
}

type fieldEntry struct {
	suffix string
	reason datacontract.Reason
}

type mappedRecord struct {
	state       string
	startMode   string
	nativeState string
	entries     []fieldEntry
}

func mapRecord(rec record, platform string) mappedRecord {
	if platform == "windows" {
		return mapWindowsRecord(rec)
	}
	return mapLinuxRecord(rec)
}

func truncateNativeState(text string) (string, bool) {
	if utf8.RuneCountInString(text) <= maxNativeState {
		return text, false
	}
	out := make([]rune, 0, maxNativeState)
	for _, r := range text {
		if len(out) == maxNativeState {
			break
		}
		out = append(out, r)
	}
	return string(out), true
}

func validNativeToken(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func mapLinuxRecord(rec record) mappedRecord {
	mapped := mappedRecord{state: stateUnknown, startMode: startUnknown}
	if rec.nativeUnknown {
		mapped.nativeState = stateUnknown
		if rec.unitFileKnown {
			mapped.startMode = mapUnitFileState(rec.unitFileState)
		} else if rec.startModeReason != "" {
			mapped.entries = append(mapped.entries, fieldEntry{"start_mode", rec.startModeReason})
		}
		return mapped
	}
	activeOK := validNativeToken(rec.activeState)
	subOK := validNativeToken(rec.subState)
	activeText, subText := rec.activeState, rec.subState
	if !activeOK {
		activeText = stateUnknown
	}
	if !subOK {
		subText = stateUnknown
	}
	if !activeOK || !subOK {
		mapped.entries = append(mapped.entries, fieldEntry{"native_state", datacontract.ReasonInvalidSourceData})
	} else {
		switch rec.activeState {
		case "active":
			if rec.subState == "running" || rec.subState == "exited" || rec.subState == "reloading" {
				mapped.state = stateRunning
			}
		case "reloading":
			mapped.state = stateRunning
		case "activating":
			mapped.state = stateStarting
		case "deactivating":
			mapped.state = stateStopping
		case "inactive":
			mapped.state = stateStopped
		case "failed":
			mapped.state = stateFailed
		}
	}
	native, truncated := truncateNativeState(activeText + "/" + subText)
	mapped.nativeState = native
	if truncated {
		mapped.entries = append(mapped.entries, fieldEntry{"native_state", datacontract.ReasonTruncated})
	}
	if !rec.unitFileKnown {
		if rec.startModeReason != "" {
			mapped.entries = append(mapped.entries, fieldEntry{"start_mode", rec.startModeReason})
		}
		return mapped
	}
	mapped.startMode = mapUnitFileState(rec.unitFileState)
	return mapped
}

// mapUnitFileState is the exhaustive UnitFileState mapping.
// The static-to-automatic step is documented as lossy.
func mapUnitFileState(state string) string {
	switch state {
	case "enabled", "enabled-runtime", "static":
		return startAutomatic
	case "disabled":
		return startManual
	case "masked", "masked-runtime":
		return startMasked
	}
	return startUnknown
}

// Windows SERVICE_* current-state codes and the service-
// specific-error constant, pinned for the mapping.
const (
	winServiceStopped         = 0x00000001
	winServiceStartPending    = 0x00000002
	winServiceStopPending     = 0x00000003
	winServiceRunning         = 0x00000004
	winServiceContinuePending = 0x00000005
	winServicePausePending    = 0x00000006
	winServicePaused          = 0x00000007
	winErrorServiceSpecific   = 1064 // ERROR_SERVICE_SPECIFIC_ERROR

	winBootStart   = 0x00000000
	winSystemStart = 0x00000001
	winAutoStart   = 0x00000002
	winDemandStart = 0x00000003
	winDisabled    = 0x00000004
)

func mapWindowsRecord(rec record) mappedRecord {
	mapped := mappedRecord{
		state:       mapWindowsState(rec.winCurrentState, rec.win32ExitCode),
		startMode:   startUnknown,
		nativeState: windowsStateName(rec.winCurrentState),
	}
	if !rec.winStartKnown {
		if rec.startModeReason != "" {
			mapped.entries = append(mapped.entries, fieldEntry{"start_mode", rec.startModeReason})
		}
		return mapped
	}
	mapped.startMode = mapWindowsStartType(rec.winStartType)
	return mapped
}

// mapWindowsState is exhaustive over dwCurrentState. A stopped
// service whose Win32 exit code is non-zero (and not the
// service-specific marker, whose handling is B4) is failed;
// paused has no normalised value and stays unknown.
func mapWindowsState(current, win32Exit uint32) string {
	switch current {
	case winServiceRunning:
		return stateRunning
	case winServiceStopped:
		if win32Exit != 0 && win32Exit != winErrorServiceSpecific {
			return stateFailed
		}
		return stateStopped
	case winServiceStartPending, winServiceContinuePending:
		return stateStarting
	case winServiceStopPending, winServicePausePending:
		return stateStopping
	}
	return stateUnknown
}

func windowsStateName(current uint32) string {
	switch current {
	case winServiceStopped:
		return "SERVICE_STOPPED"
	case winServiceStartPending:
		return "SERVICE_START_PENDING"
	case winServiceStopPending:
		return "SERVICE_STOP_PENDING"
	case winServiceRunning:
		return "SERVICE_RUNNING"
	case winServiceContinuePending:
		return "SERVICE_CONTINUE_PENDING"
	case winServicePausePending:
		return "SERVICE_PAUSE_PENDING"
	case winServicePaused:
		return "SERVICE_PAUSED"
	}
	return stateUnknown
}

func mapWindowsStartType(startType uint32) string {
	switch startType {
	case winBootStart, winSystemStart, winAutoStart:
		return startAutomatic
	case winDemandStart:
		return startManual
	case winDisabled:
		return startDisabled
	}
	return startUnknown
}
