// Package revocation implements per-role signed revocation
// lists (issue #45): persistent anti-rollback and staleness
// state with accepted envelopes persisted per role like
// trust bundles, the explicit own-certificate terminal flag,
// the emergency-revocation union, enforcement queries, and
// the courier fetch loop over GET /v1/revocations. Pure
// list verification lives in the verify subpackage so the
// privileged helper can share it (amendment D).
package revocation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/revocation/verify"
)

// ErrCorruptState reports corrupt or later-absent revocation
// state: fail-closed, never reset (amendment C).
var ErrCorruptState = errors.New("revocation: state is corrupt")

// AuditWriter is the audit sink (transport.AuditWriter shape).
type AuditWriter interface {
	Write(ev audit.Event) error
}

// SignerLookup resolves an envelope keyid against the union
// of the effective anchor sets, returning the signer's raw
// Ed25519 public key and the role whose set supplied it.
// It is consulted per fetch (never captured once), exactly
// like the trust-anchor bootstrap provider.
type SignerLookup func(keyID string) (pub ed25519.PublicKey, role string, ok bool)

// Config carries Store dependencies. Production wiring
// supplies the state/config directories, audit writer and
// the rotation lookup; tests inject temp directories, a
// fake lookup, an injected clock and a memory audit sink.
type Config struct {
	StateDir  string
	ConfigDir string
	Audit     AuditWriter
	Stderr    io.Writer
	Now       func() time.Time
	Lookup    SignerLookup
	// OwnCert, when set, supplies the active certificate
	// serial (canonical) and machine_id for terminality
	// checks (amendment F). Nil disables the own-certificate
	// check (tests that do not exercise it).
	OwnCert func() (serialCanon string, machineID string, ok bool)
	// OnTerminal, when set, is invoked once when the
	// own-certificate terminal transition fires.
	OnTerminal func()
}

type roleState struct {
	ListVersion     uint64 `json:"list_version"`
	PayloadSHA256   string `json:"payload_sha256"`
	IssuedAt        string `json:"issued_at"`
	NextUpdate      string `json:"next_update"`
	AcceptedAt      string `json:"accepted_at"`
	SignerKeyID     string `json:"signer_key_id"`
	SignerPublicKey string `json:"signer_public_key"`
}

type ownFlag struct {
	CertificateSerial string `json:"certificate_serial"`
	MachineID         string `json:"machine_id"`
	Source            string `json:"source"`
	DetectedAt        string `json:"detected_at"`
}

type stateFile struct {
	FormatVersion         int                   `json:"format_version"`
	FirstSeenAt           string                `json:"first_seen_at"`
	OwnCertificateRevoked *ownFlag              `json:"own_certificate_revoked"`
	Roles                 map[string]*roleState `json:"roles"`
}

type acceptedList struct {
	payload       *verify.Payload
	payloadSHA256 string
	signerKeyID   string
	signerPub     ed25519.PublicKey
	acceptedAt    time.Time
	set           verify.EntrySet
}

type snapshot struct {
	corrupt            bool
	firstSeen          time.Time
	roles              map[string]*acceptedList
	own                *ownFlag
	emergency          []verify.EmergencyEntry
	emergencyMalformed bool
	emergencyPresent   bool
	emergencyHash      string
	emergencyLoaded    bool
	lastFetchAt        time.Time
	lastFetchResult    string
}

// Store is the revocation state holder: immutable snapshots
// swapped atomically, persisted accept-then-swap, and pure
// enforcement queries over (snapshot, emergency set, now).
type Store struct {
	cfg  Config
	snap atomic.Pointer[snapshot]
	mu   sync.Mutex // serialises accept/reload/persist

	lastEmergencyRead time.Time
}

func (s *Store) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func (s *Store) stderr() io.Writer {
	if s.cfg.Stderr != nil {
		return s.cfg.Stderr
	}
	return io.Discard
}

func (s *Store) logLine(message string) {
	fmt.Fprintf(s.stderr(), "sealrun serve: %s\n", message)
}

// NewStore builds an unloaded store; call LoadOrCreate before
// serving queries.
func NewStore(cfg Config) *Store {
	s := &Store{cfg: cfg}
	s.snap.Store(&snapshot{roles: map[string]*acceptedList{}})
	return s
}

func (s *Store) statePath() string {
	return filepath.Join(s.cfg.StateDir, paths.RevocationStateFileName)
}

func (s *Store) markerPath() string {
	return filepath.Join(s.cfg.StateDir, paths.RevocationFirstSeenFileName)
}

func (s *Store) envelopePath(role string) string {
	return filepath.Join(s.cfg.StateDir, paths.RevocationDirName, role+".list.json")
}

// EmergencyPath is the agent emergency-revocation file.
func (s *Store) EmergencyPath() string {
	return filepath.Join(s.cfg.ConfigDir, paths.RevocationsEmergencyFileName)
}

// --- persistence wiring ---

func readGuardedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("revocation: %s is not a regular file", filepath.Base(path))
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("revocation: %s is oversize", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("revocation: %s is oversize", filepath.Base(path))
	}
	return data, nil
}

func writeFileAtomicSync(dir, name string, content []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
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
	if _, err := tmp.Write(content); err != nil {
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
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	renamed = true
	syncDir(dir)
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

func formatSecond(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func parseSecond(s string) (time.Time, bool) {
	if len(s) != 20 {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func zeroRoleState() *roleState {
	return &roleState{}
}

func emptyStateFile(firstSeen string) *stateFile {
	st := &stateFile{FormatVersion: 1, FirstSeenAt: firstSeen, Roles: map[string]*roleState{}}
	for _, role := range verify.Roles {
		st.Roles[role] = zeroRoleState()
	}
	return st
}

func marshalState(st *stateFile) ([]byte, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// EnsureFirstSeen creates the first-seen marker and an
// initial zero state file when both are absent (enrolment
// or first serve, amendment C). Existing files are left
// untouched, whatever their content.
func EnsureFirstSeen(stateDir string, now time.Time) error {
	if stateDir == "" {
		return errors.New("revocation: state directory is empty")
	}
	markerPath := filepath.Join(stateDir, paths.RevocationFirstSeenFileName)
	statePath := filepath.Join(stateDir, paths.RevocationStateFileName)
	_, markerErr := os.Lstat(markerPath)
	_, stateErr := os.Lstat(statePath)
	// At least one exists: creation is not ours to redo. A
	// lone file is corruption handled fail-closed at load.
	if markerErr == nil || stateErr == nil {
		return nil
	}
	if !errors.Is(markerErr, os.ErrNotExist) || !errors.Is(stateErr, os.ErrNotExist) {
		return fmt.Errorf("revocation: cannot stat first-seen artefacts")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	firstSeen := formatSecond(now)
	marker, err := json.Marshal(struct {
		FirstSeenAt string `json:"first_seen_at"`
	}{FirstSeenAt: firstSeen})
	if err != nil {
		return err
	}
	marker = append(marker, '\n')
	if err := writeFileAtomicSync(stateDir, paths.RevocationFirstSeenFileName, marker); err != nil {
		return err
	}
	stBytes, err := marshalState(emptyStateFile(firstSeen))
	if err != nil {
		return err
	}
	return writeFileAtomicSync(stateDir, paths.RevocationStateFileName, stBytes)
}

// LoadOrCreate loads persisted state for serve startup,
// creating marker+state on the very first start (upgrade
// path, amendment C). Any later absence, disagreement or
// corruption yields a corrupt snapshot (fail-closed) and
// ErrCorruptState; nothing is reset or repaired.
func (s *Store) LoadOrCreate() error {
	if s.cfg.StateDir == "" {
		return errors.New("revocation: state directory is empty")
	}
	now := s.now()
	_, markerErr := os.Lstat(s.markerPath())
	_, stateErr := os.Lstat(s.statePath())
	markerAbsent := errors.Is(markerErr, os.ErrNotExist)
	stateAbsent := errors.Is(stateErr, os.ErrNotExist)
	if markerAbsent && stateAbsent {
		if err := EnsureFirstSeen(s.cfg.StateDir, now); err != nil {
			s.setCorrupt()
			return ErrCorruptState
		}
		s.logLine("revocation state initialised (first_seen_at recorded)")
	}
	if markerAbsent != stateAbsent {
		s.setCorrupt()
		return ErrCorruptState
	}
	snap, err := s.loadFromDisk(now)
	if err != nil {
		s.setCorrupt()
		return ErrCorruptState
	}
	s.snap.Store(snap)
	// Baseline emergency load (no transition audit for a
	// valid first load; a malformed first load audits once).
	s.reloadEmergencyLocked(true)
	return nil
}

func (s *Store) setCorrupt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.snap.Load()
	n := &snapshot{corrupt: true, roles: map[string]*acceptedList{}}
	if cur != nil {
		n.firstSeen = cur.firstSeen
		n.emergency = cur.emergency
		n.emergencyMalformed = cur.emergencyMalformed
	}
	s.snap.Store(n)
}

// Corrupt reports whether the loaded snapshot is corrupt
// state (fail-closed: no list accepted, no admission).
func (s *Store) Corrupt() bool {
	snap := s.snap.Load()
	return snap != nil && snap.corrupt
}

var (
	stateFields     = map[string]bool{"format_version": true, "first_seen_at": true, "own_certificate_revoked": true, "roles": true}
	roleStateFields = map[string]bool{"list_version": true, "payload_sha256": true, "issued_at": true, "next_update": true, "accepted_at": true, "signer_key_id": true, "signer_public_key": true}
	ownFlagFields   = map[string]bool{"certificate_serial": true, "machine_id": true, "source": true, "detected_at": true}
	markerFields    = map[string]bool{"first_seen_at": true}
)

func (s *Store) loadFromDisk(now time.Time) (*snapshot, error) {
	markerBytes, err := readGuardedFile(s.markerPath(), 4<<10)
	if err != nil {
		return nil, err
	}
	mf, ok := strictObjectMap(markerBytes, markerFields)
	if !ok || len(mf) != 1 {
		return nil, ErrCorruptState
	}
	markerFirst, ok := strictString(mf["first_seen_at"])
	if !ok {
		return nil, ErrCorruptState
	}
	firstSeen, ok := parseSecond(markerFirst)
	if !ok {
		return nil, ErrCorruptState
	}
	stateBytes, err := readGuardedFile(s.statePath(), 64<<10)
	if err != nil {
		return nil, ErrCorruptState
	}
	st, err := decodeStateFile(stateBytes)
	if err != nil {
		return nil, err
	}
	if st.FirstSeenAt != markerFirst {
		return nil, ErrCorruptState
	}
	snap := &snapshot{firstSeen: firstSeen, roles: map[string]*acceptedList{}, own: st.OwnCertificateRevoked}
	for _, role := range verify.Roles {
		rs := st.Roles[role]
		if rs == nil {
			return nil, ErrCorruptState
		}
		if rs.ListVersion == 0 {
			continue
		}
		al, err := s.loadEnvelope(role, rs, now)
		if err != nil {
			return nil, err
		}
		snap.roles[role] = al
	}
	return snap, nil
}

func decodeStateFile(data []byte) (*stateFile, error) {
	fields, ok := strictObjectMap(data, stateFields)
	if !ok || len(fields) != len(stateFields) {
		return nil, ErrCorruptState
	}
	fv, ok := strictInt(fields["format_version"])
	if !ok || fv != 1 {
		return nil, ErrCorruptState
	}
	firstSeen, ok := strictString(fields["first_seen_at"])
	if !ok {
		return nil, ErrCorruptState
	}
	if _, pok := parseSecond(firstSeen); !pok {
		return nil, ErrCorruptState
	}
	// own_certificate_revoked: null or the exact object.
	ownRaw := strings.TrimSpace(string(fields["own_certificate_revoked"]))
	var own *ownFlag
	if ownRaw != "null" {
		of, ok := strictObjectMap(fields["own_certificate_revoked"], ownFlagFields)
		if !ok || len(of) != len(ownFlagFields) {
			return nil, ErrCorruptState
		}
		serial, ok1 := strictString(of["certificate_serial"])
		mid, ok2 := strictString(of["machine_id"])
		source, ok3 := strictString(of["source"])
		detected, ok4 := strictString(of["detected_at"])
		if !ok1 || !ok2 || !ok3 || !ok4 || (source != "signed" && source != "emergency") {
			return nil, ErrCorruptState
		}
		if _, pok := parseSecond(detected); !pok {
			return nil, ErrCorruptState
		}
		own = &ownFlag{CertificateSerial: serial, MachineID: mid, Source: source, DetectedAt: detected}
	}
	// roles: object keyed by exactly the five role names.
	rolesDec := json.NewDecoder(strings.NewReader(string(fields["roles"])))
	var roleNames []string
	roleRaws := map[string]json.RawMessage{}
	{
		tok, err := rolesDec.Token()
		if err != nil {
			return nil, ErrCorruptState
		}
		if delim, isDelim := tok.(json.Delim); !isDelim || delim != '{' {
			return nil, ErrCorruptState
		}
		for rolesDec.More() {
			kt, err := rolesDec.Token()
			if err != nil {
				return nil, ErrCorruptState
			}
			name, isStr := kt.(string)
			if !isStr || !verify.IsRole(name) {
				return nil, ErrCorruptState
			}
			if _, dup := roleRaws[name]; dup {
				return nil, ErrCorruptState
			}
			var raw json.RawMessage
			if err := rolesDec.Decode(&raw); err != nil {
				return nil, ErrCorruptState
			}
			roleRaws[name] = raw
			roleNames = append(roleNames, name)
		}
	}
	if len(roleNames) != len(verify.Roles) {
		return nil, ErrCorruptState
	}
	st := &stateFile{FormatVersion: 1, FirstSeenAt: firstSeen, OwnCertificateRevoked: own, Roles: map[string]*roleState{}}
	for _, role := range verify.Roles {
		raw, present := roleRaws[role]
		if !present {
			return nil, ErrCorruptState
		}
		rs, err := decodeRoleState(raw)
		if err != nil {
			return nil, err
		}
		st.Roles[role] = rs
	}
	return st, nil
}

func decodeRoleState(raw json.RawMessage) (*roleState, error) {
	fields, ok := strictObjectMap(raw, roleStateFields)
	if !ok || len(fields) != len(roleStateFields) {
		return nil, ErrCorruptState
	}
	// list_version via strict uint text.
	lvText := strings.TrimSpace(string(fields["list_version"]))
	var lv uint64
	{
		if lvText == "" {
			return nil, ErrCorruptState
		}
		for i := 0; i < len(lvText); i++ {
			if lvText[i] < '0' || lvText[i] > '9' {
				return nil, ErrCorruptState
			}
		}
		if len(lvText) > 1 && lvText[0] == '0' {
			return nil, ErrCorruptState
		}
		n := uint64(0)
		for i := 0; i < len(lvText); i++ {
			n = n*10 + uint64(lvText[i]-'0')
		}
		lv = n
	}
	get := func(name string) (string, bool) { return strictString(fields[name]) }
	hash, ok1 := get("payload_sha256")
	issued, ok2 := get("issued_at")
	next, ok3 := get("next_update")
	accepted, ok4 := get("accepted_at")
	signer, ok5 := get("signer_key_id")
	signerPub, ok6 := get("signer_public_key")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return nil, ErrCorruptState
	}
	rs := &roleState{ListVersion: lv, PayloadSHA256: hash, IssuedAt: issued, NextUpdate: next, AcceptedAt: accepted, SignerKeyID: signer, SignerPublicKey: signerPub}
	if lv == 0 {
		if hash != "" || issued != "" || next != "" || accepted != "" || signer != "" || signerPub != "" {
			return nil, ErrCorruptState
		}
		return rs, nil
	}
	if !isLowerHex64(hash) || !isLowerHex64(signer) {
		return nil, ErrCorruptState
	}
	for _, ts := range []string{issued, next, accepted} {
		if _, pok := parseSecond(ts); !pok {
			return nil, ErrCorruptState
		}
	}
	pub, err := base64.StdEncoding.DecodeString(signerPub)
	if err != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != signerPub {
		return nil, ErrCorruptState
	}
	return rs, nil
}

// loadEnvelope re-verifies one persisted envelope in full
// against the recorded signer key and state (amendment C).
func (s *Store) loadEnvelope(role string, rs *roleState, now time.Time) (*acceptedList, error) {
	data, err := readGuardedFile(s.envelopePath(role), verify.MaxEnvelopeBytes)
	if err != nil {
		return nil, ErrCorruptState
	}
	env, ok := verify.DecodeEnvelope(data)
	if !ok {
		return nil, ErrCorruptState
	}
	pub, err := base64.StdEncoding.DecodeString(rs.SignerPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrCorruptState
	}
	if env.KeyID != rs.SignerKeyID || !env.Verify(ed25519.PublicKey(pub)) {
		return nil, ErrCorruptState
	}
	if verify.PayloadSHA256(env.Payload) != rs.PayloadSHA256 {
		return nil, ErrCorruptState
	}
	payload, err := verify.DecodePayload(env.Payload)
	if err != nil {
		return nil, ErrCorruptState
	}
	if payload.RootRole != role || payload.SignerKeyID != rs.SignerKeyID ||
		payload.ListVersion != rs.ListVersion ||
		formatSecond(payload.IssuedAt) != rs.IssuedAt ||
		formatSecond(payload.NextUpdate) != rs.NextUpdate {
		return nil, ErrCorruptState
	}
	if err := payload.ValidateSemantics(now); err != nil {
		return nil, ErrCorruptState
	}
	return &acceptedList{
		payload: payload, payloadSHA256: rs.PayloadSHA256,
		signerKeyID: rs.SignerKeyID, signerPub: append(ed25519.PublicKey(nil), pub...),
		set: verify.NewEntrySet(payload.Entries),
	}, nil
}

// persistState writes the state file atomically from a
// snapshot-shaped state. Caller holds s.mu (or is in
// single-threaded startup).
func (s *Store) persistState(st *stateFile) error {
	b, err := marshalState(st)
	if err != nil {
		return err
	}
	return writeFileAtomicSync(s.cfg.StateDir, paths.RevocationStateFileName, b)
}

// stateFromSnapshotLocked renders the current snapshot as a
// state file (caller holds s.mu).
func (s *Store) stateFromSnapshotLocked(snap *snapshot) *stateFile {
	st := emptyStateFile(formatSecond(snap.firstSeen))
	st.OwnCertificateRevoked = snap.own
	for role, al := range snap.roles {
		st.Roles[role] = &roleState{
			ListVersion:     al.payload.ListVersion,
			PayloadSHA256:   al.payloadSHA256,
			IssuedAt:        formatSecond(al.payload.IssuedAt),
			NextUpdate:      formatSecond(al.payload.NextUpdate),
			AcceptedAt:      formatSecond(snapAcceptedAt(al)),
			SignerKeyID:     al.signerKeyID,
			SignerPublicKey: base64.StdEncoding.EncodeToString(al.signerPub),
		}
	}
	return st
}

// acceptedAt is carried on the acceptedList via payload
// acceptance time stored in the set's wrapper; see
// acceptedList.acceptedAt field set at acceptance. Kept as
// a field-access helper for readability.
func snapAcceptedAt(al *acceptedList) time.Time { return al.acceptedAt }

// --- audit helpers ---

func eventForRole(role string) string {
	switch role {
	case verify.RoleCatalogue:
		return audit.EventRevocationCatalogue
	case verify.RoleJobSigning:
		return audit.EventRevocationJobSigning
	case verify.RoleOperator:
		return audit.EventRevocationOperator
	case verify.RoleUpdate:
		return audit.EventRevocationUpdate
	default:
		return audit.EventRevocationCA
	}
}

// WriteAudit writes one audit entry, reporting failure on
// stderr (accept-then-audit: the fact stands, the log line
// says the entry is missing). Returns whether written.
func (s *Store) WriteAudit(ev audit.Event) bool {
	if s.cfg.Audit == nil {
		s.logLine("audit_unavailable (no audit sink configured)")
		return false
	}
	if ev.ParameterNames == nil {
		ev.ParameterNames = []string{}
	}
	if err := s.cfg.Audit.Write(ev); err != nil {
		s.logLine("audit_unavailable (revocation outcome could not be recorded)")
		return false
	}
	return true
}

func (s *Store) baseEvent(event, status, code, signer string, exitCode int, started time.Time) audit.Event {
	return audit.Event{
		SchemaVersion:    1,
		TS:               s.now().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            event,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      signer,
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           status,
		ReasonCode:       code,
		ExitCode:         exitCode,
		DurationMs:       time.Since(started).Milliseconds(),
		AgentVersion:     buildinfo.Version,
	}
}

// --- snapshot accessors (pure queries) ---

func (s *Store) snapshot() *snapshot { return s.snap.Load() }

// Versions returns the accepted list_version per role
// (0 while never accepted), for the heartbeat request.
func (s *Store) Versions() map[string]uint64 {
	out := map[string]uint64{}
	for _, role := range verify.Roles {
		out[role] = 0
	}
	snap := s.snapshot()
	if snap == nil {
		return out
	}
	for role, al := range snap.roles {
		if al != nil && al.payload != nil {
			out[role] = al.payload.ListVersion
		}
	}
	return out
}

// IsKeyRevoked reports whether keyID is revoked for role by
// the accepted signed list or the emergency file.
func (s *Store) IsKeyRevoked(role, keyID string) bool {
	snap := s.snapshot()
	if snap == nil || snap.corrupt {
		return false
	}
	if al := snap.roles[role]; al != nil && al.set.KeyRevoked(keyID) {
		return true
	}
	return verify.EmergencyEntrySet(snap.emergency, role).KeyRevoked(keyID)
}

// IsServerCertRevoked reports whether the canonical serial
// is named by a ca entry with empty machine_id (signed or
// emergency).
func (s *Store) IsServerCertRevoked(serialCanon string) bool {
	snap := s.snapshot()
	if snap == nil || snap.corrupt {
		return false
	}
	if al := snap.roles[verify.RoleCA]; al != nil && al.set.ServerCertRevoked(serialCanon) {
		return true
	}
	return verify.EmergencyEntrySet(snap.emergency, verify.RoleCA).ServerCertRevoked(serialCanon)
}

// OwnCertRevokedBy reports whether the exact (serial,
// machine_id) pair is revoked, and by which source
// ("signed" wins over "emergency").
func (s *Store) OwnCertRevokedBy(serialCanon, machineID string) (bool, string, string) {
	snap := s.snapshot()
	if snap == nil || snap.corrupt {
		return false, "", ""
	}
	if al := snap.roles[verify.RoleCA]; al != nil && al.set.OwnCertRevoked(serialCanon, machineID) {
		return true, "signed", al.signerKeyID
	}
	if verify.EmergencyEntrySet(snap.emergency, verify.RoleCA).OwnCertRevoked(serialCanon, machineID) {
		return true, "emergency", ""
	}
	return false, "", ""
}

// FreshState is a role's freshness classification.
type FreshState int

const (
	FreshNeverFetched FreshState = iota
	FreshFresh
	FreshReadOnlyGrace
	FreshStale
)

// Freshness classifies one role at now. Zero accepted list:
// never-fetched (read-only grace runs from first_seen_at).
func (s *Store) freshnessOf(snap *snapshot, role string, now time.Time) (FreshState, time.Time) {
	al := snap.roles[role]
	if al == nil {
		if !snap.firstSeen.IsZero() {
			return FreshNeverFetched, snap.firstSeen.Add(7 * 24 * time.Hour)
		}
		return FreshNeverFetched, time.Time{}
	}
	next := al.payload.NextUpdate
	switch {
	case !now.After(next):
		return FreshFresh, next
	case !now.After(next.Add(7 * 24 * time.Hour)):
		return FreshReadOnlyGrace, next.Add(7 * 24 * time.Hour)
	default:
		return FreshStale, next.Add(7 * 24 * time.Hour)
	}
}

// SensitiveAllowed reports whether every listed role is
// fresh (now ≤ next_update, accepted) and state is neither
// corrupt nor emergency-malformed.
func (s *Store) SensitiveAllowed(roles []string, now time.Time) bool {
	snap := s.snapshot()
	if snap == nil || snap.corrupt || snap.emergencyMalformed {
		return false
	}
	for _, role := range roles {
		st, _ := s.freshnessOf(snap, role, now)
		if st != FreshFresh {
			return false
		}
	}
	return true
}

// ReadOnlyAllowed reports whether every listed role is
// inside its bound (fresh, grace, or never-fetched grace).
func (s *Store) ReadOnlyAllowed(roles []string, now time.Time) bool {
	snap := s.snapshot()
	if snap == nil || snap.corrupt || snap.emergencyMalformed {
		return false
	}
	for _, role := range roles {
		st, deadline := s.freshnessOf(snap, role, now)
		switch st {
		case FreshFresh, FreshReadOnlyGrace:
			// inside bound
		case FreshNeverFetched:
			if deadline.IsZero() || now.After(deadline) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// EmergencyMalformed reports the malformed-emergency flag.
func (s *Store) EmergencyMalformed() bool {
	snap := s.snapshot()
	return snap != nil && snap.emergencyMalformed
}

// EmergencyCount returns the number of parsed emergency
// entries for status reporting.
func (s *Store) EmergencyCount() int {
	snap := s.snapshot()
	if snap == nil {
		return 0
	}
	return len(snap.emergency)
}

// OwnFlagged reports whether the persisted terminal flag is
// set.
func (s *Store) OwnFlagged() bool {
	snap := s.snapshot()
	return snap != nil && snap.own != nil
}

// SetLastFetch records the last fetch attempt outcome for
// status reporting.
func (s *Store) SetLastFetch(at time.Time, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.snap.Load()
	if cur == nil {
		return
	}
	n := *cur
	n.lastFetchAt = at
	n.lastFetchResult = result
	s.snap.Store(&n)
}

// RoleStatus is one role's status-reporting row.
type RoleStatus struct {
	ListVersion uint64
	NextUpdate  time.Time
	State       FreshState
	Deadline    time.Time
}

// StatusSnapshot is the memory-only revocation status.
type StatusSnapshot struct {
	Roles                 map[string]RoleStatus
	EmergencyEntries      int
	EmergencyMalformed    bool
	OwnCertificateRevoked bool
	Corrupt               bool
	LastFetchAt           time.Time
	LastFetchResult       string
}

// Status returns the current in-memory status (no I/O).
func (s *Store) Status(now time.Time) StatusSnapshot {
	snap := s.snapshot()
	out := StatusSnapshot{Roles: map[string]RoleStatus{}}
	if snap == nil {
		return out
	}
	out.EmergencyEntries = len(snap.emergency)
	out.EmergencyMalformed = snap.emergencyMalformed
	out.OwnCertificateRevoked = snap.own != nil
	out.Corrupt = snap.corrupt
	out.LastFetchAt = snap.lastFetchAt
	out.LastFetchResult = snap.lastFetchResult
	for _, role := range verify.Roles {
		st, deadline := s.freshnessOf(snap, role, now)
		row := RoleStatus{State: st, Deadline: deadline}
		if al := snap.roles[role]; al != nil {
			row.ListVersion = al.payload.ListVersion
			row.NextUpdate = al.payload.NextUpdate
		}
		out.Roles[role] = row
	}
	return out
}

// sortedRoles is a small deterministic helper for tests and
// status lines.
func sortedRoles() []string {
	out := append([]string(nil), verify.Roles...)
	sort.Strings(out)
	return out
}

// sha256HexBytes hashes raw bytes (transition detection).
func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
