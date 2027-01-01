package revocation

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// ReloadEmergency re-reads the agent emergency file now,
// auditing exactly one revocation_emergency entry per
// transition (set change, into malformed, out of malformed)
// and firing the own-certificate check after a change.
// It is safe to call from the serve loop's idle watcher
// (amendment K: observed within 60 seconds even when idle)
// and from enforcement closures before a decision batch.
func (s *Store) ReloadEmergency() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadEmergencyLocked(false)
	s.lastEmergencyRead = s.now()
}

// MaybeReloadEmergency reloads when the cached read is at
// least one second old (the pinned cache bound), so calling
// it before every enforcement decision stays cheap.
func (s *Store) MaybeReloadEmergency() {
	if !s.now().After(s.lastEmergencyRead.Add(time.Second)) && s.snapshotLocked().emergencyLoaded {
		return
	}
	s.ReloadEmergency()
}

// reloadEmergencyLocked performs the read + transition
// audit. Caller holds s.mu. baseline records the first load
// of a run (a valid first load is not a change).
func (s *Store) reloadEmergencyLocked(baseline bool) {
	cur := s.snapshotLocked()
	path := s.EmergencyPath()
	data, err := readGuardedFile(path, 4<<20)
	present := err == nil
	if err != nil && !os.IsNotExist(err) {
		// Unreadable-but-present artefacts (symlink, oversize,
		// directory) are malformed content, fail-closed.
		if _, serr := os.Lstat(path); serr == nil {
			present = true
			data = nil
			err = nil
		}
	}
	hash := "absent"
	if present {
		hash = sha256HexBytes(data)
	}
	wasLoaded := cur.emergencyLoaded
	wasMalformed := cur.emergencyMalformed
	if wasLoaded && hash == cur.emergencyHash && present == cur.emergencyPresent {
		return
	}
	var entries []verify.EmergencyEntry
	malformed := false
	if present {
		parsed, perr := verify.ParseEmergency(data)
		if perr != nil {
			malformed = true
		} else {
			entries = parsed
		}
	}
	next := *cur
	next.emergency = entries
	next.emergencyMalformed = malformed
	next.emergencyPresent = present
	next.emergencyHash = hash
	next.emergencyLoaded = true
	s.snap.Store(&next)
	if !wasLoaded && baseline {
		if malformed {
			s.writeEmergencyAudit(false, rejection.CodeTrustStoreInvalid)
		}
	} else if wasLoaded {
		switch {
		case malformed && !wasMalformed:
			s.writeEmergencyAudit(false, rejection.CodeTrustStoreInvalid)
		case !malformed && wasMalformed:
			s.writeEmergencyAudit(true, "")
		case !malformed && !wasMalformed:
			s.writeEmergencyAudit(true, "")
		}
	}
	// Own-certificate emergency entries fire the terminal
	// check on every load (including baseline).
	s.checkOwnLocked(s.now())
}

func (s *Store) writeEmergencyAudit(success bool, code string) {
	status := "success"
	exit := 0
	if !success {
		status = "rejected"
		exit = 3
	}
	s.WriteAudit(s.baseEvent(audit.EventRevocationEmergency, status, code, "", exit, s.now()))
}

// CheckOwnCertificate reports whether the given active
// certificate is revoked by the ca list or the emergency
// file, without mutating state (renewal guard, amendment F).
func (s *Store) CheckOwnCertificate(serialCanon, machineID string) bool {
	revoked, _, _ := s.OwnCertRevokedBy(serialCanon, machineID)
	return revoked
}

// checkOwnLocked fires the terminal transition when the
// active certificate is now revoked. Caller holds s.mu.
func (s *Store) checkOwnLocked(now time.Time) {
	if s.cfg.OwnCert == nil {
		return
	}
	serial, machineID, ok := s.cfg.OwnCert()
	if !ok || serial == "" {
		return
	}
	revoked, source, signer := s.OwnCertRevokedBy(serial, machineID)
	if !revoked {
		return
	}
	s.markOwnRevokedLocked(serial, machineID, source, signer, now)
}

// MarkOwnRevoked persists the terminal flag (once), audits
// the transition exactly once, and invokes OnTerminal. It
// reports whether the terminal state is now in force.
func (s *Store) MarkOwnRevoked(serialCanon, machineID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.markOwnRevokedLocked(serialCanon, machineID, "", "", s.now())
}

func (s *Store) markOwnRevokedLocked(serialCanon, machineID, source, signer string, now time.Time) bool {
	cur := s.snapshotLocked()
	if cur.own != nil {
		return true
	}
	if source == "" {
		_, src, sgn := s.OwnCertRevokedBy(serialCanon, machineID)
		source, signer = src, sgn
	}
	if source == "" {
		source = "signed"
	}
	flag := &ownFlag{
		CertificateSerial: serialCanon,
		MachineID:         machineID,
		Source:            source,
		DetectedAt:        formatSecond(now),
	}
	next := *cur
	next.own = flag
	st := s.stateFromSnapshotLocked(&next)
	if err := s.persistState(st); err != nil {
		s.logLine("revocation: terminal flag could not be persisted (in-memory terminal state kept)")
	}
	s.snap.Store(&next)
	// Exactly one transition audit entry (amendment I).
	s.WriteAudit(s.baseEvent(audit.EventRevocationCA, "rejected", rejection.CodeCertificateRevoked, signer, 3, now))
	s.logLine("own machine certificate revoked (certificate_revoked); serve stopping")
	if s.cfg.OnTerminal != nil {
		// Invoked under s.mu; the wired callback only records
		// intent and cancels a context, never calls back
		// into the store.
		s.cfg.OnTerminal()
	}
	return true
	// unreachable marker (flag just set)
}

// ClearOwnRevokedFlag clears the persisted terminal flag
// in place (fresh-key re-enrolment recovery, amendment F),
// preserving roles and first_seen_at. A missing or corrupt
// state file is left untouched (fail-closed stands) and
// reports nil: enrolment must not fail on revocation state
// it does not own.
func ClearOwnRevokedFlag(stateDir string) error {
	if stateDir == "" {
		return fmt.Errorf("revocation: state directory is empty")
	}
	path := filepath.Join(stateDir, paths.RevocationStateFileName)
	data, err := readGuardedFile(path, 64<<10)
	if err != nil {
		return nil
	}
	st, err := decodeStateFile(data)
	if err != nil || st.OwnCertificateRevoked == nil {
		return nil
	}
	st.OwnCertificateRevoked = nil
	b, err := marshalState(st)
	if err != nil {
		return nil
	}
	_ = writeFileAtomicSync(stateDir, paths.RevocationStateFileName, b)
	return nil
}

// ClearOwnRevoked clears the terminal flag after a
// successful fresh-key re-enrolment whose new certificate
// is not itself revoked (amendment F), preserving roles,
// envelopes and first_seen_at.
func (s *Store) ClearOwnRevoked() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.snapshotLocked()
	if cur.own == nil {
		return nil
	}
	next := *cur
	next.own = nil
	st := s.stateFromSnapshotLocked(&next)
	if err := s.persistState(st); err != nil {
		return err
	}
	s.snap.Store(&next)
	return nil
}
