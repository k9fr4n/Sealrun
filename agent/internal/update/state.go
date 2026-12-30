package update

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// Agent update state (amendments A/C): discovery/staging state
// mirroring the helper authoritative outcomes. The helper
// state governs installation; this file owns discovery,
// staging, rejection aggregation and the last outcome the
// heartbeat reports. Corrupt state is fail-closed and never
// silently reset.

type transition struct {
	FromBuild             uint64 `json:"from_build"`
	ToBuild               uint64 `json:"to_build"`
	Version               string `json:"version"`
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	SignerKeyID           string `json:"signer_key_id"`
	Mode                  string `json:"mode"`
}

type rejectionAgg struct {
	Key        string `json:"key"` // manifest hash or hint build + reason
	ReasonCode string `json:"reason_code"`
	Count      uint64 `json:"count"`
	FirstAt    string `json:"first_at"`
	LastAt     string `json:"last_at"`
}

type state struct {
	FormatVersion  int         `json:"format_version"`
	HighWaterBuild uint64      `json:"high_water_build"`
	InstalledBuild uint64      `json:"installed_build"`
	PreviousBuild  uint64      `json:"previous_build"`
	FailedBuild    uint64      `json:"failed_build"`
	Phase          string      `json:"phase"` // idle, staged, held, installing, failed
	Transition     *transition `json:"transition"`
	LastOutcome    string      `json:"last_outcome"`
	// LastObserved is "<hash>:<outcome>" of the last helper
	// transition outcome already audited by this side.
	LastObserved  string        `json:"last_observed"`
	Rejection     *rejectionAgg `json:"rejection"`
	LastHintAt    string        `json:"last_hint_at,omitempty"`
	LastAttemptAt string        `json:"last_attempt_at,omitempty"`
}

var (
	stateFields      = map[string]bool{"format_version": true, "high_water_build": true, "installed_build": true, "previous_build": true, "failed_build": true, "phase": true, "transition": true, "last_outcome": true, "last_observed": true, "rejection": true, "last_hint_at": true, "last_attempt_at": true}
	transitionFields = map[string]bool{"from_build": true, "to_build": true, "version": true, "manifest_payload_sha256": true, "signer_key_id": true, "mode": true}
	rejectionFields  = map[string]bool{"key": true, "reason_code": true, "count": true, "first_at": true, "last_at": true}
)

type store struct {
	mu      sync.Mutex
	path    string
	dir     string
	st      state
	corrupt bool
	loaded  bool
}

func newStore(path string) *store {
	return &store{path: path, dir: filepath.Dir(path)}
}

// load reads the state file. Absent bootstraps from the own
// build when valid and > 0 (amendment A); a dev build creates
// nothing. Present-but-defective marks the store corrupt.
func (s *store) load(ownBuild uint64, ownValid bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	info, err := os.Lstat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.st = state{
				FormatVersion: 1, Phase: "idle", LastOutcome: OutcomeNone,
			}
			if ownValid && ownBuild > 0 {
				s.st.HighWaterBuild = ownBuild
				s.st.InstalledBuild = ownBuild
				if werr := s.persistLocked(); werr != nil {
					s.corrupt = true
				}
			}
			return
		}
		s.corrupt = true
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		s.corrupt = true
		return
	}
	f, err := os.Open(s.path)
	if err != nil {
		s.corrupt = true
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		s.corrupt = true
		return
	}
	st, ok := decodeState(data)
	if !ok {
		s.corrupt = true
		return
	}
	s.st = st
}

func (s *store) snapshot() (state, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return state{}, true
	}
	out := s.st
	if s.st.Transition != nil {
		tr := *s.st.Transition
		out.Transition = &tr
	}
	if s.st.Rejection != nil {
		rj := *s.st.Rejection
		out.Rejection = &rj
	}
	return out, false
}

func (s *store) mutate(fn func(*state)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return fmt.Errorf("update state is corrupt")
	}
	before := s.st
	if s.st.Transition != nil {
		tr := *s.st.Transition
		before.Transition = &tr
	}
	if s.st.Rejection != nil {
		rj := *s.st.Rejection
		before.Rejection = &rj
	}
	fn(&s.st)
	if err := s.persistLocked(); err != nil {
		s.st = before
		return err
	}
	return nil
}

func (s *store) persistLocked() error {
	data, err := json.Marshal(&s.st)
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
	syncDir(s.dir)
	return nil
}

func syncDir(dir string) {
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

func decodeState(data []byte) (state, bool) {
	fields, ok := strictObject(data, stateFields)
	if !ok {
		return state{}, false
	}
	for _, req := range []string{"format_version", "high_water_build", "installed_build", "previous_build", "failed_build", "phase", "transition", "last_outcome", "last_observed", "rejection"} {
		if _, present := fields[req]; !present {
			return state{}, false
		}
	}
	version, ok1 := strictUint(fields["format_version"])
	highWater, ok2 := strictUint(fields["high_water_build"])
	installed, ok3 := strictUint(fields["installed_build"])
	previous, ok4 := strictUint(fields["previous_build"])
	failedB, ok5 := strictUint(fields["failed_build"])
	phase, ok6 := strictStr(fields["phase"])
	lastOutcome, ok7 := strictStr(fields["last_outcome"])
	lastObserved, ok8 := strictStr(fields["last_observed"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || version != 1 {
		return state{}, false
	}
	switch phase {
	case "idle", "staged", "held", "installing", "failed":
	default:
		return state{}, false
	}
	switch lastOutcome {
	case OutcomeNone, OutcomeStaged, OutcomeHeld, OutcomeInstalling, OutcomeCommitted, OutcomeRolledBack, OutcomeFailed, OutcomeRejected:
	default:
		return state{}, false
	}
	out := state{
		FormatVersion: 1, HighWaterBuild: highWater, InstalledBuild: installed,
		PreviousBuild: previous, FailedBuild: failedB, Phase: phase,
		LastOutcome: lastOutcome, LastObserved: lastObserved,
	}
	if v, present := fields["last_hint_at"]; present {
		s2, ok := strictStr(v)
		if !ok {
			return state{}, false
		}
		out.LastHintAt = s2
	}
	if v, present := fields["last_attempt_at"]; present {
		s2, ok := strictStr(v)
		if !ok {
			return state{}, false
		}
		out.LastAttemptAt = s2
	}
	trRaw := bytes.TrimSpace(fields["transition"])
	if string(trRaw) != "null" {
		tr, ok := decodeTransition(trRaw)
		if !ok {
			return state{}, false
		}
		out.Transition = tr
	}
	rjRaw := bytes.TrimSpace(fields["rejection"])
	if string(rjRaw) != "null" {
		rj, ok := decodeRejection(rjRaw)
		if !ok {
			return state{}, false
		}
		out.Rejection = rj
	}
	return out, true
}

func decodeTransition(raw []byte) (*transition, bool) {
	fields, ok := strictObject(raw, transitionFields)
	if !ok || len(fields) != len(transitionFields) {
		return nil, false
	}
	fromB, ok1 := strictUint(fields["from_build"])
	toB, ok2 := strictUint(fields["to_build"])
	version, ok3 := strictStr(fields["version"])
	hash, ok4 := strictStr(fields["manifest_payload_sha256"])
	signer, ok5 := strictStr(fields["signer_key_id"])
	mode, ok6 := strictStr(fields["mode"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return nil, false
	}
	if mode != "manual" && mode != "auto" {
		return nil, false
	}
	return &transition{FromBuild: fromB, ToBuild: toB, Version: version, ManifestPayloadSHA256: hash, SignerKeyID: signer, Mode: mode}, true
}

func decodeRejection(raw []byte) (*rejectionAgg, bool) {
	fields, ok := strictObject(raw, rejectionFields)
	if !ok || len(fields) != len(rejectionFields) {
		return nil, false
	}
	key, ok1 := strictStr(fields["key"])
	reason, ok2 := strictStr(fields["reason_code"])
	count, ok3 := strictUint(fields["count"])
	first, ok4 := strictStr(fields["first_at"])
	last, ok5 := strictStr(fields["last_at"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, false
	}
	return &rejectionAgg{Key: key, ReasonCode: reason, Count: count, FirstAt: first, LastAt: last}, true
}
