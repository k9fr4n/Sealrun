// Startup load, exactly as pinned: before the first sync and
// before the first heartbeat can report a version, a usable local
// catalogue.json is verified (trust store loaded fresh, then
// VerifyAndAcceptWithVerified — idempotent for the already
// accepted file) and published. A missing file is not an error in
// managed mode (no snapshot, version 0, first sync proceeds). A
// present but invalid, unverifiable or state-contradicting file —
// including the crash-ordering case where state is ahead of the
// file — publishes nothing, audits exactly one rejection with the
// precise code, logs to stderr, and the sync proceeds: until a
// catalogue verifies, the agent authorises nothing. Corrupt state
// fails closed the same way and is never reset; the heartbeat
// still runs degraded.

package cataloguesync

import (
	"fmt"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// StartupLoad performs the pinned startup load. It never returns an
// error: every outcome is fail-closed locally (no snapshot) and the
// first sync attempt follows immediately in Run.
func (s *Syncer) StartupLoad() {
	realStart := time.Now()
	// Amendment J' one-time migration, before any verification
	// reads the state location: a legacy config-directory
	// catalogue is copied atomically into state only when no
	// state catalogue exists, never overwriting and never
	// deleting the legacy file. The copy is then verified
	// below exactly like a synced catalogue, so migration
	// grants no trust.
	_ = paths.MigrateLegacyCatalogue(s.configDir, s.stateDir)
	data, err := catalogue.ReadEnvelopeFile(s.cataloguePath)
	if err != nil {
		if rejection.CodeOf(err) == rejection.CodeCatalogueMissing {
			s.logLine("catalogue startup: no usable catalogue (catalogue_missing)")
			return
		}
		s.startupReject(err, 0, "", realStart)
		return
	}
	trustStore, terr := catalogue.LoadTrustStore(s.trustDir)
	if terr != nil {
		code := rejection.CodeOf(terr)
		if code != rejection.CodeCatalogueUnknownKey && code != rejection.CodeTrustStoreInvalid {
			code = rejection.CodeTrustStoreInvalid
		}
		s.auditRejection(code, 0, "", time.Since(realStart).Milliseconds())
		s.logLine(fmt.Sprintf("catalogue sync rejected (%s)", code))
		s.logLine(fmt.Sprintf("catalogue startup: no usable catalogue (%s)", code))
		return
	}
	cat, verr := catalogue.VerifyAndAcceptWithVerified(data, trustStore, s.stateDir)
	if verr != nil {
		code := rejection.CodeOf(verr)
		version, signer := uint64(0), ""
		if code == rejection.CodeCatalogueRollback && cat != nil {
			version, signer = cat.Version, cat.SignerKeyID
		} else if !knownCatalogueCode(code) {
			code = rejection.CodeCatalogueInvalid
		}
		s.startupRejectCode(code, version, signer, realStart)
		return
	}
	snap := &Snapshot{
		Catalogue:     cat,
		Version:       cat.Version,
		PayloadSHA256: cat.PayloadSHA256,
		SignerKeyID:   cat.SignerKeyID,
		AcceptedAt:    s.nowFn(),
	}
	s.holder.publish(snap)
	s.setLastEnvelope(data)
	s.recordPublished(snap)
	s.logLine(fmt.Sprintf("catalogue loaded (version %d)", snap.Version))
}

func (s *Syncer) startupReject(err error, version uint64, signer string, realStart time.Time) {
	code := rejection.CodeOf(err)
	if !knownCatalogueCode(code) {
		code = rejection.CodeCatalogueInvalid
	}
	s.startupRejectCode(code, version, signer, realStart)
}

func (s *Syncer) startupRejectCode(code string, version uint64, signer string, realStart time.Time) {
	s.auditRejection(code, version, signer, time.Since(realStart).Milliseconds())
	s.logLine(fmt.Sprintf("catalogue sync rejected (%s)", code))
	s.logLine(fmt.Sprintf("catalogue startup: no usable catalogue (%s)", code))
}
