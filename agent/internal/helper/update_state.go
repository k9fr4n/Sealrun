package helper

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Helper authoritative signed-update state (amendment C): the
// helper state directory copy of the high-water mark, builds,
// in-flight transition, update anti-replay/idempotency records
// and the update-revocation mirror high-water. The agent state
// mirrors outcomes from the status mirror; this file governs
// installation. Corruption fails apply_update closed and never
// touches restart_service.

const (
	updatePhaseIdle         = "idle"
	updatePhasePrepared     = "prepared"
	updatePhaseSwapping     = "swapping"
	updatePhaseAgentHealth  = "agent_health"
	updatePhaseHelperHealth = "helper_health"
	updatePhaseRollingBack  = "rolling_back"
	updatePhaseFailed       = "failed"
)

type updateTransition struct {
	FromBuild             uint64 `json:"from_build"`
	ToBuild               uint64 `json:"to_build"`
	Version               string `json:"version"`
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	SignerKeyID           string `json:"signer_key_id"`
	Mode                  string `json:"mode"`
	Peer                  string `json:"peer,omitempty"`
	AgentSHA256           string `json:"agent_sha256"`
	HelperSHA256          string `json:"helper_sha256"`
	DeadlineAt            string `json:"deadline_at,omitempty"`
	StartedAt             string `json:"started_at"`
}

type updateRequestRecord struct {
	RequestID             string `json:"request_id"`
	FrameSHA256           string `json:"frame_sha256"`
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	Outcome               string `json:"outcome"` // accepted, committed, rolled_back, failed, refused
	ReasonCode            string `json:"reason_code"`
	AuditID               string `json:"audit_id"`
	Transition            string `json:"transition"`
	CreatedAt             string `json:"created_at"`
}

type updateManifestRecord struct {
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	Outcome               string `json:"outcome"` // installing, committed, rolled_back, failed
}

type updateState struct {
	FormatVersion       int                    `json:"format_version"`
	HighWaterBuild      uint64                 `json:"high_water_build"`
	InstalledBuild      uint64                 `json:"installed_build"`
	PreviousBuild       uint64                 `json:"previous_build"`
	FailedBuild         uint64                 `json:"failed_build"`
	Phase               string                 `json:"phase"`
	Transition          *updateTransition      `json:"transition"`
	LastOutcome         string                 `json:"last_outcome"`
	MirrorListVersion   uint64                 `json:"mirror_list_version"`
	MirrorPayloadSHA256 string                 `json:"mirror_payload_sha256"`
	Requests            []updateRequestRecord  `json:"requests"`
	Manifests           []updateManifestRecord `json:"manifests"`
}

var (
	updateStateFields     = map[string]bool{"format_version": true, "high_water_build": true, "installed_build": true, "previous_build": true, "failed_build": true, "phase": true, "transition": true, "last_outcome": true, "mirror_list_version": true, "mirror_payload_sha256": true, "requests": true, "manifests": true}
	updateTransitionField = map[string]bool{"from_build": true, "to_build": true, "version": true, "manifest_payload_sha256": true, "signer_key_id": true, "mode": true, "peer": true, "agent_sha256": true, "helper_sha256": true, "deadline_at": true, "started_at": true}
	updateRequestFields   = map[string]bool{"request_id": true, "frame_sha256": true, "manifest_payload_sha256": true, "outcome": true, "reason_code": true, "audit_id": true, "transition": true, "created_at": true}
	updateManifestFields  = map[string]bool{"manifest_payload_sha256": true, "outcome": true}
)

type updateStateStore struct {
	mu      sync.Mutex
	path    string
	dir     string
	state   updateState
	corrupt bool
}

func newUpdateState(highWater, installed uint64) updateState {
	return updateState{
		FormatVersion: 1, HighWaterBuild: highWater, InstalledBuild: installed,
		Phase: updatePhaseIdle, LastOutcome: "none",
		Requests: []updateRequestRecord{}, Manifests: []updateManifestRecord{},
	}
}

// loadUpdateState loads the authoritative update state. Absent
// bootstraps from the helper's own build when valid and > 0
// (amendment A); a dev build creates nothing. Present but
// defective returns a corrupt store (apply_update fails
// closed; the helper still serves restart_service).
func loadUpdateState(path string, ownBuild uint64, ownValid bool, now func() time.Time) (*updateStateStore, error) {
	st := &updateStateStore{path: path, dir: filepath.Dir(path)}
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		st.corrupt = true
		return st, nil
	}
	if os.IsNotExist(err) {
		st.state = newUpdateState(0, 0)
		if ownValid && ownBuild > 0 {
			st.state.HighWaterBuild = ownBuild
			st.state.InstalledBuild = ownBuild
			if werr := st.persistLocked(); werr != nil {
				st.corrupt = true
			}
		}
		return st, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		st.corrupt = true
		return st, nil
	}
	f, err := os.Open(path)
	if err != nil {
		st.corrupt = true
		return st, nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		st.corrupt = true
		return st, nil
	}
	decoded, ok := decodeUpdateState(data)
	if !ok {
		st.corrupt = true
		return st, nil
	}
	st.state = decoded
	return st, nil
}

func (s *updateStateStore) snapshot() (updateState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return updateState{}, true
	}
	return cloneUpdateState(s.state), false
}

func cloneUpdateState(st updateState) updateState {
	out := st
	if st.Transition != nil {
		tr := *st.Transition
		out.Transition = &tr
	}
	out.Requests = append([]updateRequestRecord(nil), st.Requests...)
	out.Manifests = append([]updateManifestRecord(nil), st.Manifests...)
	return out
}

// mutate applies fn to the state and persists atomically.
// A persist failure leaves the in-memory state unchanged by
// restoring the pre-mutation snapshot.
func (s *updateStateStore) mutate(fn func(*updateState)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return fmt.Errorf("update state is corrupt")
	}
	before := cloneUpdateState(s.state)
	fn(&s.state)
	if err := s.persistLocked(); err != nil {
		s.state = before
		return err
	}
	return nil
}

func (s *updateStateStore) persistLocked() error {
	if s.state.Requests == nil {
		s.state.Requests = []updateRequestRecord{}
	}
	if s.state.Manifests == nil {
		s.state.Manifests = []updateManifestRecord{}
	}
	data, err := json.Marshal(&s.state)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "update-state.json.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	renamed = true
	syncUpdateDir(s.dir)
	return nil
}

func syncUpdateDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func (st *updateState) requestRecord(requestID string) (updateRequestRecord, bool) {
	for _, r := range st.Requests {
		if r.RequestID == requestID {
			return r, true
		}
	}
	return updateRequestRecord{}, false
}

func (st *updateState) manifestOutcome(hash string) (string, bool) {
	for _, m := range st.Manifests {
		if m.ManifestPayloadSHA256 == hash {
			return m.Outcome, true
		}
	}
	return "", false
}

func (st *updateState) setManifestOutcome(hash, outcome string) {
	for i := range st.Manifests {
		if st.Manifests[i].ManifestPayloadSHA256 == hash {
			st.Manifests[i].Outcome = outcome
			return
		}
	}
	st.Manifests = append(st.Manifests, updateManifestRecord{ManifestPayloadSHA256: hash, Outcome: outcome})
}

// sortedRequestRecords keeps persisted records deterministic.
func (st *updateState) sortRecords() {
	sort.Slice(st.Requests, func(i, j int) bool { return st.Requests[i].RequestID < st.Requests[j].RequestID })
}

func decodeUpdateState(data []byte) (updateState, bool) {
	fields, ok := objectFields(data, updateStateFields)
	if !ok || len(fields) != len(updateStateFields) {
		return updateState{}, false
	}
	version, ok1 := strictUint64Field(fields["format_version"])
	highWater, ok2 := strictUint64Field(fields["high_water_build"])
	installed, ok3 := strictUint64Field(fields["installed_build"])
	previous, ok4 := strictUint64Field(fields["previous_build"])
	failed, ok5 := strictUint64Field(fields["failed_build"])
	mirrorVersion, ok6 := strictUint64Field(fields["mirror_list_version"])
	phase, ok7 := strictStringField(fields["phase"])
	lastOutcome, ok8 := strictStringField(fields["last_outcome"])
	mirrorHash, ok9 := strictStringField(fields["mirror_payload_sha256"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 || version != 1 {
		return updateState{}, false
	}
	switch phase {
	case updatePhaseIdle, updatePhasePrepared, updatePhaseSwapping, updatePhaseAgentHealth, updatePhaseHelperHealth, updatePhaseRollingBack, updatePhaseFailed:
	default:
		return updateState{}, false
	}
	switch lastOutcome {
	case "none", "committed", "rolled_back", "failed", "rejected":
	default:
		return updateState{}, false
	}
	if mirrorHash != "" && !isLowerHex64Local(mirrorHash) {
		return updateState{}, false
	}
	out := updateState{
		FormatVersion: 1, HighWaterBuild: highWater, InstalledBuild: installed,
		PreviousBuild: previous, FailedBuild: failed, Phase: phase,
		LastOutcome: lastOutcome, MirrorListVersion: mirrorVersion, MirrorPayloadSHA256: mirrorHash,
	}
	trRaw := bytes.TrimSpace(fields["transition"])
	if string(trRaw) != "null" {
		tr, ok := decodeUpdateTransition(trRaw)
		if !ok {
			return updateState{}, false
		}
		out.Transition = tr
	}
	requests, ok := decodeRequestArray(fields["requests"])
	if !ok {
		return updateState{}, false
	}
	out.Requests = requests
	manifests, ok := decodeManifestArray(fields["manifests"])
	if !ok {
		return updateState{}, false
	}
	out.Manifests = manifests
	return out, true
}

func decodeUpdateTransition(raw []byte) (*updateTransition, bool) {
	fields, ok := objectFields(raw, updateTransitionField)
	if !ok {
		return nil, false
	}
	for _, req := range []string{"from_build", "to_build", "version", "manifest_payload_sha256", "signer_key_id", "mode", "agent_sha256", "helper_sha256", "started_at"} {
		if _, present := fields[req]; !present {
			return nil, false
		}
	}
	fromB, ok1 := strictUint64Field(fields["from_build"])
	toB, ok2 := strictUint64Field(fields["to_build"])
	version, ok3 := strictStringField(fields["version"])
	hash, ok4 := strictStringField(fields["manifest_payload_sha256"])
	signer, ok5 := strictStringField(fields["signer_key_id"])
	mode, ok6 := strictStringField(fields["mode"])
	agentSHA, ok7 := strictStringField(fields["agent_sha256"])
	helperSHA, ok8 := strictStringField(fields["helper_sha256"])
	started, ok9 := strictStringField(fields["started_at"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 {
		return nil, false
	}
	if !isLowerHex64Local(hash) || !isLowerHex64Local(agentSHA) || !isLowerHex64Local(helperSHA) || !isLowerHex64Local(signer) {
		return nil, false
	}
	if mode != "manual" && mode != "auto" {
		return nil, false
	}
	tr := &updateTransition{
		FromBuild: fromB, ToBuild: toB, Version: version, ManifestPayloadSHA256: hash,
		SignerKeyID: signer, Mode: mode, AgentSHA256: agentSHA, HelperSHA256: helperSHA, StartedAt: started,
	}
	if rawPeer, present := fields["peer"]; present {
		p, ok := strictStringField(rawPeer)
		if !ok {
			return nil, false
		}
		tr.Peer = p
	}
	if rawDeadline, present := fields["deadline_at"]; present {
		d, ok := strictStringField(rawDeadline)
		if !ok {
			return nil, false
		}
		tr.DeadlineAt = d
	}
	return tr, true
}

func decodeRequestArray(raw json.RawMessage) ([]updateRequestRecord, bool) {
	items, ok := rawArray(raw)
	if !ok {
		return nil, false
	}
	out := []updateRequestRecord{}
	for _, item := range items {
		fields, ok := objectFields(item, updateRequestFields)
		if !ok || len(fields) != len(updateRequestFields) {
			return nil, false
		}
		rid, o1 := strictStringField(fields["request_id"])
		frame, o2 := strictStringField(fields["frame_sha256"])
		hash, o3 := strictStringField(fields["manifest_payload_sha256"])
		outcome, o4 := strictStringField(fields["outcome"])
		reason, o5 := strictStringField(fields["reason_code"])
		auditID, o6 := strictStringField(fields["audit_id"])
		transition, o7 := strictStringField(fields["transition"])
		created, o8 := strictStringField(fields["created_at"])
		if !o1 || !o2 || !o3 || !o4 || !o5 || !o6 || !o7 || !o8 {
			return nil, false
		}
		out = append(out, updateRequestRecord{
			RequestID: rid, FrameSHA256: frame, ManifestPayloadSHA256: hash,
			Outcome: outcome, ReasonCode: reason, AuditID: auditID,
			Transition: transition, CreatedAt: created,
		})
	}
	return out, true
}

func decodeManifestArray(raw json.RawMessage) ([]updateManifestRecord, bool) {
	items, ok := rawArray(raw)
	if !ok {
		return nil, false
	}
	out := []updateManifestRecord{}
	for _, item := range items {
		fields, ok := objectFields(item, updateManifestFields)
		if !ok || len(fields) != len(updateManifestFields) {
			return nil, false
		}
		hash, o1 := strictStringField(fields["manifest_payload_sha256"])
		outcome, o2 := strictStringField(fields["outcome"])
		if !o1 || !o2 || !isLowerHex64Local(hash) {
			return nil, false
		}
		out = append(out, updateManifestRecord{ManifestPayloadSHA256: hash, Outcome: outcome})
	}
	return out, true
}

func rawArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, isDelim := tok.(json.Delim); !isDelim || d != '[' {
		return nil, false
	}
	var out []json.RawMessage
	for dec.More() {
		var item json.RawMessage
		if err := dec.Decode(&item); err != nil {
			return nil, false
		}
		out = append(out, item)
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	return out, true
}
