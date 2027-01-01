package enrol

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation"
)

// persistKind distinguishes a persistence failure before the swap
// (old enrolment or nothing remains visible) from a cleanup
// failure after the new enrolment is already in place.
type persistKind int

const (
	persistOK persistKind = iota
	persistFailedBeforeSwap
	persistFailedAfterSwap
)

type artefactFile struct {
	name    string
	content []byte
}

// persistAndFinish persists a validated response atomically,
// then audits success. A success-audit write failure after
// persistence is reported plainly (exit 1, audit_unavailable)
// and never claimed as audited success.
func persistAndFinish(opts Options, in exchangeInput, validated validatedResponse) Result {
	// Amendment C: enrolment.json carries static fields
	// only. machine_fingerprint and certificate_not_after
	// are no longer written; identity generation and the
	// certificate window are authoritative in
	// identity/current.json once migration/rotation applies.
	md := enrolmentFile{
		ProtocolVersion:     "1",
		MachineID:           in.id.MachineID,
		ServerURL:           opts.Config.Server.URL,
		CAFingerprint:       opts.Config.Server.CAFingerprint,
		JobSigningPublicKey: validated.jobSigningPublicKey,
		JobSigningKeyID:     validated.jobKeyID,
		EnrolledAt:          opts.now().UTC().Format(time.RFC3339),
	}
	jsonBytes, err := json.Marshal(md)
	if err != nil {
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgPersistFailed))
	}
	jsonBytes = append(jsonBytes, '\n')
	files := []artefactFile{
		{name: enrolmentFileName, content: jsonBytes},
		{name: clientCertName, content: canonicalPEM([]*x509.Certificate{validated.clientCert})},
		{name: caBundleName, content: canonicalPEM(validated.bundle)},
	}
	kind := persistArtefacts(opts, in.stateDir, in.existingExists, files)
	switch kind {
	case persistOK:
		// Fresh identity key (amendment F): commit the new
		// key and certificate into the identity layout and
		// clear the revocation terminal flag. The enrolment
		// artefacts above already bind the new key.
		if in.freshPriv != nil {
			if cerr := identity.CommitFreshKey(in.stateDir, in.freshPriv, validated.clientCert, canonicalPEM(validated.bundle)); cerr != nil {
				return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgPersistFailed))
			}
			_ = revocation.ClearOwnRevokedFlag(in.stateDir)
		}
		// First-seen marker at enrolment (amendment C):
		// write-if-absent; a failure here is recovered at
		// the first serve startup creation instead.
		_ = revocation.EnsureFirstSeen(in.stateDir, opts.now())
		if werr := in.sess.write(failure{}, true); werr != nil {
			return Result{
				Status: "rejected", Code: auditWriteCode(werr),
				Message: msgPersistedNoAudit, ExitCode: 1,
			}
		}
		return Result{
			Status:              "enrolled",
			MachineID:           in.id.MachineID,
			Fingerprint:         in.id.Fingerprint,
			JobSigningKeyID:     validated.jobKeyID,
			CertificateNotAfter: validated.certNotAfter,
			EnrolmentDir:        paths.EnrolmentDir(in.stateDir),
			ExitCode:            0,
		}
	case persistFailedAfterSwap:
		fail := failedFailure(rejection.CodeEnrolmentRejected, msgPersistedNoClean)
		if werr := in.sess.write(fail, false); werr != nil {
			return Result{
				Status: "rejected", Code: auditWriteCode(werr),
				Message: msgPersistedNoAudit, ExitCode: 1,
			}
		}
		res := Result{Status: "rejected", Code: fail.code, Message: fail.message, ExitCode: fail.exit}
		return res
	default:
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgPersistFailed))
	}
}

// persistArtefacts writes all files into a staging directory in
// the state dir (0700, same filesystem), fsyncs each file and the
// staging directory, then renames it into place. With an existing
// enrolment (--force-reenrol) the old directory is first renamed
// to enrolment.previous-<random>, the staging directory renamed
// to enrolment, the state dir fsynced, and the previous directory
// removed. A crash mid-swap leaves either the old or the new
// complete enrolment plus a recoverable previous directory (see
// recoverState). Presence of enrolment/enrolment.json defines
// "enrolled"; staging directories are never read as state.
func persistArtefacts(opts Options, stateDir string, existingExists bool, files []artefactFile) persistKind {
	hook := func(point string) error {
		if opts.persistHook != nil {
			return opts.persistHook(point)
		}
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return persistFailedBeforeSwap
	}
	stagingDir, err := makeStagingDir(stateDir)
	if err != nil {
		return persistFailedBeforeSwap
	}
	renamed := false
	cleanupStaging := func() {
		if !renamed {
			_ = os.RemoveAll(stagingDir)
		}
	}
	if err := hook("write-files"); err != nil {
		cleanupStaging()
		return persistFailedBeforeSwap
	}
	for _, f := range files {
		if err := writeFileSync(stagingDir, f.name, f.content); err != nil {
			cleanupStaging()
			return persistFailedBeforeSwap
		}
	}
	syncDir(stagingDir)

	enrolDir := paths.EnrolmentDir(stateDir)
	if !existingExists {
		if _, err := os.Lstat(enrolDir); err == nil {
			cleanupStaging()
			return persistFailedBeforeSwap
		}
		if err := hook("swap-new"); err != nil {
			cleanupStaging()
			return persistFailedBeforeSwap
		}
		if err := os.Rename(stagingDir, enrolDir); err != nil {
			cleanupStaging()
			return persistFailedBeforeSwap
		}
		renamed = true
		syncDir(stateDir)
		return persistOK
	}

	// Force swap.
	previousDir, err := unusedSiblingPath(stateDir, previousPrefix)
	if err != nil {
		cleanupStaging()
		return persistFailedBeforeSwap
	}
	if err := hook("swap-old"); err != nil {
		cleanupStaging()
		return persistFailedBeforeSwap
	}
	if err := os.Rename(enrolDir, previousDir); err != nil {
		cleanupStaging()
		return persistFailedBeforeSwap
	}
	syncDir(stateDir)
	rollback := func() {
		// Best-effort immediate rollback; if it fails, startup
		// recovery (previous + no enrolment) restores it.
		_ = os.Rename(previousDir, enrolDir)
		syncDir(stateDir)
		cleanupStaging()
	}
	if err := hook("swap-new"); err != nil {
		rollback()
		return persistFailedBeforeSwap
	}
	if err := os.Rename(stagingDir, enrolDir); err != nil {
		rollback()
		return persistFailedBeforeSwap
	}
	renamed = true
	syncDir(stateDir)
	if err := hook("remove-previous"); err != nil {
		return persistFailedAfterSwap
	}
	if err := os.RemoveAll(previousDir); err != nil {
		return persistFailedAfterSwap
	}
	syncDir(stateDir)
	return persistOK
}

func makeStagingDir(stateDir string) (string, error) {
	for attempts := 0; attempts < 8; attempts++ {
		suffix, err := randomSuffix()
		if err != nil {
			return "", err
		}
		path := filepath.Join(stateDir, stagingPrefix+suffix)
		if err := os.Mkdir(path, 0o700); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		return path, nil
	}
	return "", errors.New("enrol: cannot create staging directory")
}

func unusedSiblingPath(stateDir, prefix string) (string, error) {
	for attempts := 0; attempts < 8; attempts++ {
		suffix, err := randomSuffix()
		if err != nil {
			return "", err
		}
		path := filepath.Join(stateDir, prefix+suffix)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return path, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("enrol: cannot allocate sibling path")
}

func randomSuffix() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeFileSync(dir, name string, content []byte) error {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
