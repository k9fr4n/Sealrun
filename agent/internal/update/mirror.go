package update

import (
	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// statusMirror is the agent-readable helper status mirror
// (amendment C), written atomically by the helper after every
// transition. The agent cannot write it under packaged ACLs.
type statusMirror struct {
	FormatVersion  uint64
	Phase          string
	HighWaterBuild uint64
	InstalledBuild uint64
	PreviousBuild  uint64
	FailedBuild    uint64
	LastOutcome    string
	FromBuild      uint64
	ToBuild        uint64
	Version        string
	ManifestSHA256 string
	SignerKeyID    string
	Mode           string
	DeadlineAt     string
	UpdatedAt      string
}

var mirrorFields = map[string]bool{
	"format_version": true, "phase": true,
	"high_water_build": true, "installed_build": true,
	"previous_build": true, "failed_build": true, "last_outcome": true,
	"from_build": true, "to_build": true, "version": true,
	"manifest_payload_sha256": true, "signer_key_id": true,
	"mode": true, "deadline_at": true, "updated_at": true,
}

func (c *Coordinator) readMirror() *statusMirror {
	return readMirrorFile(c.deps.MirrorPath)
}

// MirrorInfo reports the status mirror's phase and transition
// builds for startup self-tests. ok is false with no mirror.
func (c *Coordinator) MirrorInfo() (phase string, fromBuild, toBuild uint64, hash string, ok bool) {
	m := c.readMirror()
	if m == nil {
		return "", 0, 0, "", false
	}
	return m.Phase, m.FromBuild, m.ToBuild, m.ManifestSHA256, true
}

func readMirrorFile(path string) *statusMirror {
	if path == "" {
		return nil
	}
	data, err := readGuarded(path, 64<<10)
	if err != nil {
		return nil
	}
	fields, ok := strictObject(data, mirrorFields)
	if !ok || len(fields) != len(mirrorFields) {
		return nil
	}
	fv, ok1 := strictUint(fields["format_version"])
	phase, ok2 := strictStr(fields["phase"])
	hw, ok3 := strictUint(fields["high_water_build"])
	inst, ok4 := strictUint(fields["installed_build"])
	prev, ok5 := strictUint(fields["previous_build"])
	failed, ok6 := strictUint(fields["failed_build"])
	outcome, ok7 := strictStr(fields["last_outcome"])
	fromB, ok8 := strictUint(fields["from_build"])
	toB, ok9 := strictUint(fields["to_build"])
	version, ok10 := strictStr(fields["version"])
	hash, ok11 := strictStr(fields["manifest_payload_sha256"])
	signer, ok12 := strictStr(fields["signer_key_id"])
	mode, ok13 := strictStr(fields["mode"])
	deadline, ok14 := strictStr(fields["deadline_at"])
	updated, ok15 := strictStr(fields["updated_at"])
	if fv != 1 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 || !ok10 || !ok11 || !ok12 || !ok13 || !ok14 || !ok15 {
		return nil
	}
	return &statusMirror{
		FormatVersion: fv, Phase: phase, HighWaterBuild: hw, InstalledBuild: inst,
		PreviousBuild: prev, FailedBuild: failed, LastOutcome: outcome,
		FromBuild: fromB, ToBuild: toB, Version: version, ManifestSHA256: hash,
		SignerKeyID: signer, Mode: mode, DeadlineAt: deadline, UpdatedAt: updated,
	}
}

// observeMirror folds a finished helper transition into agent
// state exactly once (guarded by the persisted observed key)
// and adopts the higher high-water mark. It returns whether
// an outcome was observed this call.
func (c *Coordinator) observeMirror() bool {
	m := c.readMirror()
	if m == nil {
		return false
	}
	st, corrupt := c.store.snapshot()
	if corrupt {
		return false
	}
	changed := false
	outcome := m.LastOutcome
	finished := m.Phase == "idle" && (outcome == OutcomeCommitted || outcome == OutcomeRolledBack)
	if m.Phase == "failed" {
		finished = true
		outcome = OutcomeFailed
	}
	observedNow := ""
	if finished && m.ManifestSHA256 != "" {
		observedNow = m.ManifestSHA256 + ":" + outcome
	}
	_ = c.store.mutate(func(cur *state) {
		if m.HighWaterBuild > cur.HighWaterBuild {
			cur.HighWaterBuild = m.HighWaterBuild
			changed = true
		}
		if finished && observedNow != "" && cur.LastObserved != observedNow {
			cur.LastObserved = observedNow
			cur.LastOutcome = outcome
			cur.InstalledBuild = m.InstalledBuild
			cur.PreviousBuild = m.PreviousBuild
			cur.FailedBuild = m.FailedBuild
			if outcome == OutcomeFailed {
				cur.Phase = "failed"
			} else {
				cur.Phase = "idle"
			}
			cur.Transition = nil
			changed = true
		}
	})
	if changed && finished && observedNow != "" && st.LastObserved != observedNow {
		mode := m.Mode
		if mode == "" {
			mode = c.deps.Config.Update.Mode
		}
		switch outcome {
		case OutcomeCommitted:
			c.writeAudit(audit.EventUpdateCommitted, "success", "", m.SignerKeyID, m.FromBuild, m.ToBuild, mode, m.ManifestSHA256, m.Version)
		case OutcomeRolledBack:
			c.writeAudit(audit.EventUpdateRolledBack, "failed", rejection.CodeUpdateRollback, m.SignerKeyID, m.FromBuild, m.ToBuild, mode, m.ManifestSHA256, m.Version)
		case OutcomeFailed:
			c.writeAudit(audit.EventUpdateFailed, "failed", rejection.CodeUpdateInvalid, m.SignerKeyID, m.FromBuild, m.ToBuild, mode, m.ManifestSHA256, m.Version)
		}
		return true
	}
	return changed
}
