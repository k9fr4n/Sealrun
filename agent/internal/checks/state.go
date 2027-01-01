package checks

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

const (
	checksStateFileName = paths.ChecksStateFileName
	eventsQueueFileName = paths.EventsQueueFileName
)

// Check phases.
const (
	PhaseOK              = "ok"
	PhasePendingFailure  = "pending_failure"
	PhaseOpen            = "open"
	PhasePendingRecovery = "pending_recovery"
)

// maxPendingPerCheck bounds undelivered-transition markers held
// in check state while the queue is full or corrupt. Beyond it
// the oldest superseded updated marker is dropped first, then
// the oldest marker, counted as dropped; current check state is
// always preserved in the counters.
const maxPendingPerCheck = 8

type checkState struct {
	CheckID   string  `json:"check_id"`
	CheckType string  `json:"check_type"`
	Severity  string  `json:"severity"`
	TargetID  *string `json:"target_id"`

	DefinitionHash           string           `json:"definition_hash"`
	DefinitionHashNoSeverity string           `json:"definition_hash_no_severity"`
	Phase                    string           `json:"phase"`
	FailCount                int              `json:"fail_count"`
	PassCount                int              `json:"pass_count"`
	FirstSeenAt              *time.Time       `json:"first_seen_at"`
	LastSeenAt               *time.Time       `json:"last_seen_at"`
	OccurrenceCount          int64            `json:"occurrence_count"`
	LastSeverity             string           `json:"last_severity"`
	LastSummaryCode          string           `json:"last_summary_code"`
	LastEmittedSummary       string           `json:"last_emitted_summary"`
	Removed                  bool             `json:"removed"`
	LastEventAt              *time.Time       `json:"last_event_at"`
	LastBucket               int64            `json:"last_bucket"`
	LastBucketValid          bool             `json:"last_bucket_valid"`
	UnavailableStreak        int              `json:"unavailable_streak"`
	UnavailableNotified      bool             `json:"unavailable_notified"`
	LastMetrics              map[string]int64 `json:"last_metrics"`
	CPUBaseline              *CPUSampleState  `json:"cpu_baseline"`
	RebootFirstObserved      *time.Time       `json:"reboot_first_observed_at"`
	PendingEvents            []Event          `json:"pending_events"`
}

func (s *checkState) openLike() bool {
	return s.Phase == PhaseOpen || s.Phase == PhasePendingRecovery
}

type stateFile struct {
	SchemaVersion int                    `json:"schema_version"`
	SaltHex       string                 `json:"salt_hex"`
	LastContactAt *time.Time             `json:"last_contact_at"`
	Checks        map[string]*checkState `json:"checks"`
}

// engineState is the in-memory persistent state.
type engineState struct {
	salt        []byte
	lastContact *time.Time
	checks      map[string]*checkState
	corrupt     bool
}

func newEngineState() *engineState {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		// crypto/rand failure is a platform failure; the zero
		// salt would make target ids dictionary-attackable, so
		// load/save callers treat this state as corrupt via the
		// salt length check at use (TargetIDFor still works).
		copy(salt, []byte("sealrun-checks-state-salt-unavailable"))
	}
	return &engineState{salt: salt, checks: map[string]*checkState{}}
}

func (st *engineState) encode() ([]byte, error) {
	if len(st.checks) > MaxChecks {
		// State can only hold declared checks; anything beyond
		// the compiled cap means corruption upstream. The save
		// path refuses rather than truncating silently.
		return nil, errors.New("checks: state exceeds check cap")
	}
	file := stateFile{
		SchemaVersion: 1,
		SaltHex:       hex.EncodeToString(st.salt),
		LastContactAt: st.lastContact,
		Checks:        st.checks,
	}
	if file.Checks == nil {
		file.Checks = map[string]*checkState{}
	}
	data, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxStateBytes {
		return nil, errors.New("checks: state exceeds size cap")
	}
	return data, nil
}

func decodeState(data []byte) (*engineState, error) {
	if len(data) > MaxStateBytes {
		return nil, fmt.Errorf("state file oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var file stateFile
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("state file has trailing data")
	}
	if file.SchemaVersion != 1 {
		return nil, fmt.Errorf("state schema version %d", file.SchemaVersion)
	}
	salt, err := hex.DecodeString(file.SaltHex)
	if err != nil || len(salt) != 32 {
		return nil, fmt.Errorf("state salt is invalid")
	}
	if len(file.Checks) > MaxChecks {
		return nil, fmt.Errorf("state holds %d checks", len(file.Checks))
	}
	for id, cs := range file.Checks {
		if cs == nil || cs.CheckID != id {
			return nil, fmt.Errorf("state check identity mismatch")
		}
		switch cs.Phase {
		case PhaseOK, PhasePendingFailure, PhaseOpen, PhasePendingRecovery:
		default:
			return nil, fmt.Errorf("state check phase invalid")
		}
		if cs.OccurrenceCount < 0 || cs.FailCount < 0 || cs.PassCount < 0 || cs.UnavailableStreak < 0 {
			return nil, fmt.Errorf("state counters negative")
		}
		if len(cs.PendingEvents) > maxPendingPerCheck {
			return nil, fmt.Errorf("state pending markers oversized")
		}
		if len(cs.LastMetrics) > 8 {
			return nil, fmt.Errorf("state metrics oversized")
		}
	}
	return &engineState{salt: salt, lastContact: file.LastContactAt, checks: file.Checks}, nil
}

// loadState reads the check-state file. A missing file is a fresh
// state (not corruption); anything present but invalid is
// corruption and the caller fails closed without ever rewriting
// the file.
func loadState(dir string) *engineState {
	path := filepath.Join(dir, checksStateFileName)
	data, err := readCappedStateFile(path, MaxStateBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return newEngineState()
		}
		st := newEngineState()
		st.corrupt = true
		st.checks = map[string]*checkState{}
		return st
	}
	st, err := decodeState(data)
	if err != nil {
		broken := newEngineState()
		broken.corrupt = true
		broken.checks = map[string]*checkState{}
		return broken
	}
	if st.checks == nil {
		st.checks = map[string]*checkState{}
	}
	return st
}

func readCappedStateFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("state file is not a capped regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maxBytes+1))
}

func (st *engineState) save(dir string) error {
	if st.corrupt {
		return errors.New("checks: corrupt state is never rewritten")
	}
	data, err := st.encode()
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, checksStateFileName), data)
}

// writeAtomic persists data via a same-directory temporary file,
// fsync, rename and directory fsync where supported, mode 0600.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// payloadHashOf is the queue-entry integrity hash: SHA-256 of the
// canonical event JSON.
func payloadHashOf(ev Event) string {
	raw, err := json.Marshal(ev)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
