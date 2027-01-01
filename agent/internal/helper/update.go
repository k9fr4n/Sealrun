package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

// Check reports whether the helper audit tail is intact.
func (l *auditLog) Check() error {
	if l == nil || l.w == nil {
		return fmt.Errorf("audit log unavailable")
	}
	return l.w.Check()
}

// updateAnchorLookup resolves signer keyids against the
// helper's own administrator-provisioned update anchors.
func (s *Server) updateAnchorLookup(keyID string, now time.Time) (ed25519.PublicKey, updateverify.AnchorState) {
	if s.updateAnchors == nil {
		return nil, updateverify.AnchorUnknown
	}
	for _, a := range s.updateAnchors.Anchors() {
		if a.KeyID != keyID {
			continue
		}
		if a.Revoked || !a.ValidAt(now) {
			return ed25519.PublicKey(a.PublicKey), updateverify.AnchorRevoked
		}
		return ed25519.PublicKey(a.PublicKey), updateverify.AnchorUsable
	}
	return nil, updateverify.AnchorUnknown
}

type updateMirrorInfo struct {
	set        verify.EntrySet
	version    uint64
	hash       string
	nextUpdate time.Time
	valid      bool
}

// loadUpdateMirror reads and fully verifies the mirrored
// update revocation list at apply time (amendment C). Absent,
// malformed, forged or signer-mismatched mirrors are invalid
// (the caller refuses as stale); freshness is judged by the
// caller against nextUpdate with no grace.
func (s *Server) loadUpdateMirror(now time.Time) updateMirrorInfo {
	var out updateMirrorInfo
	if s.cfg.UpdateMirrorPath == "" || s.updateAnchors == nil {
		return out
	}
	data, absent, malformed := readUpdateMirrorFile(s.cfg.UpdateMirrorPath)
	if absent || malformed {
		return out
	}
	m, err := updateverify.ParseMirror(data)
	if err != nil {
		return out
	}
	env, ok := verify.DecodeEnvelope(m.Envelope)
	if !ok || !env.Verify(ed25519.PublicKey(m.SignerPublicKey)) {
		return out
	}
	if verify.PayloadSHA256(env.Payload) != m.PayloadSHA256 {
		return out
	}
	pub, state := s.updateAnchorLookup(env.KeyID, now)
	if state != updateverify.AnchorUsable || len(pub) != ed25519.PublicKeySize {
		return out
	}
	if string(pub) != string(m.SignerPublicKey) {
		return out
	}
	payload, err := verify.DecodePayload(env.Payload)
	if err != nil || payload.RootRole != verify.RoleUpdate || payload.SignerKeyID != env.KeyID {
		return out
	}
	out.set = verify.NewEntrySet(payload.Entries)
	out.version = payload.ListVersion
	out.hash = m.PayloadSHA256
	out.nextUpdate = payload.NextUpdate
	out.valid = true
	return out
}

func readUpdateMirrorFile(path string) ([]byte, bool, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, false
		}
		return nil, false, true
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > 512<<10 {
		return nil, false, true
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, true
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (512<<10)+1))
	if err != nil || len(data) > 512<<10 {
		return nil, false, true
	}
	return data, false, false
}

// applyAuditEntry builds one apply_update audit entry in the
// pinned carriage (amendment E helper side).
func (s *Server) applyAuditEntry(base AuditEntry, event, status, reason, transition string, fromBuild, toBuild uint64, mode, hash, signer string, started time.Time) AuditEntry {
	e := base
	e.Operation = helperipc.OperationApplyUpdate
	e.CommandID = auditchain.UpdateCommandID(transition, fromBuild, toBuild, mode)
	e.ServiceName = ""
	e.CatalogueVersion = 0
	e.JobID = ""
	e.AuthorisationID = ""
	e.OperatorKeyID = signer
	e.ParametersSHA256 = hash
	e.Event = event
	e.Status = status
	e.ReasonCode = reason
	e.DurationMs = time.Since(started).Milliseconds()
	if e.DurationMs < 0 {
		e.DurationMs = 0
	}
	e.TS = s.nowFn().UTC().Format(time.RFC3339Nano)
	return e
}

func (s *Server) applyRefuse(conn net.Conn, base AuditEntry, started time.Time, req *helperipc.ApplyUpdateRequest, code string) {
	mode := "manual"
	if s.allowlist != nil && s.allowlist.UpdateMode != "" {
		mode = s.allowlist.UpdateMode
	}
	var fromB, toB uint64
	hash, signer := "", ""
	if req != nil {
		fromB, toB = req.FromBuild, req.ToBuild
		if updateverify.IsLowerHex64(req.ManifestPayloadSHA256) {
			hash = req.ManifestPayloadSHA256
		}
	}
	entry := s.applyAuditEntry(base, EventRefusal, helperipc.StatusRejected, code, "rejected", fromB, toB, mode, hash, signer, started)
	if req != nil {
		entry.RequestID = req.RequestID
	}
	if err := s.audit.Write(entry); err != nil {
		s.markBroken(err)
	}
	echo := helperipc.NilUUIDv4
	if req != nil && helperipc.IsUUIDv4(req.RequestID) {
		echo = req.RequestID
	}
	s.respond(conn, &helperipc.Response{
		Version: helperipc.Version, RequestID: echo,
		Status: helperipc.StatusRejected, ReasonCode: code,
		AuditID: entry.AuditID, CompletedAt: s.nowFn(),
	}, started)
}

// handleApplyUpdate is the apply_update pipeline (amendment C):
// peer authentication already passed; decode, schema, deadline,
// allowlist, idempotency/anti-replay, then independent
// verification of the handoff manifest (steps 1–11) before any
// swap. Acceptance persists intent and responds ok; the swap
// and restart proceed asynchronously (the agent process is
// about to be restarted and cannot wait for commit).
func (s *Server) handleApplyUpdate(conn net.Conn, acc acceptedConn, frame []byte, base AuditEntry, started time.Time, acceptAt time.Time) {
	req, err := helperipc.DecodeApplyUpdateRequest(frame)
	if err != nil {
		s.applyRefuse(conn, base, started, nil, rejection.CodeHelperRejected)
		return
	}
	if !req.ValidateSchema() || !deadlineInBounds(req.DeadlineAt, acceptAt) {
		s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
		return
	}
	if s.allowlist == nil || !s.allowlist.Operations[helperipc.OperationApplyUpdate] || req.MachineID != s.allowlist.MachineID {
		s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
		return
	}
	if s.updateStore == nil || s.updateAnchors == nil || s.install == nil {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	st, corrupt := s.updateStore.snapshot()
	if corrupt {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	if !s.updateOwnValid || s.updateOwnBuild == 0 {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	if s.updateOwnBuild < st.HighWaterBuild {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	frameSum := sha256.Sum256(frame)
	frameSHA := hex.EncodeToString(frameSum[:])
	// Own anti-replay/idempotency: an exact retry returns the
	// recorded acceptance; conflicting bytes refuse.
	if recorded, found := st.requestRecord(req.RequestID); found {
		if recorded.FrameSHA256 != frameSHA {
			s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
			return
		}
		retry := s.applyAuditEntry(base, EventIdempotentRetry, recordedOutcomeStatus(recorded.Outcome), recorded.ReasonCode, recorded.Transition, req.FromBuild, req.ToBuild, s.allowlist.UpdateMode, req.ManifestPayloadSHA256, "", started)
		retry.RequestID = req.RequestID
		retry.AuditID = recorded.AuditID
		if err := s.audit.Write(retry); err != nil {
			s.markBroken(err)
		}
		status := helperipc.StatusRejected
		if recorded.Outcome == "accepted" || recorded.Outcome == "installing" {
			status = helperipc.StatusOK
		}
		s.respond(conn, &helperipc.Response{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: status, ReasonCode: recorded.ReasonCode,
			AuditID: recorded.AuditID, CompletedAt: s.nowFn(),
		}, started)
		return
	}
	if outcome, known := st.manifestOutcome(req.ManifestPayloadSHA256); known {
		_ = outcome
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	if st.Transition != nil {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	if req.FromBuild != st.InstalledBuild || req.ToBuild <= req.FromBuild {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	now := s.nowFn()
	// Independent verification over the handoff bytes.
	manifest, entry, rerr := s.verifyHandoff(req, st, now)
	if rerr != nil {
		s.applyRefuse(conn, base, started, req, rerr.Code)
		return
	}
	if manifest.Payload.BuildNumber != req.ToBuild {
		s.applyRefuse(conn, base, started, req, rejection.CodeUpdateInvalid)
		return
	}
	// Step 10 (policy): pin veto and manual approval, both
	// re-evaluated helper-side.
	if s.allowlist.UpdatePinnedBuild != 0 && manifest.Payload.BuildNumber > s.allowlist.UpdatePinnedBuild {
		s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
		return
	}
	if s.allowlist.UpdateMode == "manual" {
		if s.cfg.ApprovalPath == "" {
			s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
			return
		}
		_, state := updateverify.LoadApproval(s.cfg.ApprovalPath, manifest.Payload.Version, manifest.Payload.BuildNumber, manifest.PayloadSHA256, now)
		if state != updateverify.ApprovalMatched {
			s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
			return
		}
	}
	// Step 11: audit-chain health on this side.
	if err := s.audit.Check(); err != nil {
		s.markBroken(err)
		s.applyRefuse(conn, base, started, req, rejection.CodeAuditChainInvalid)
		return
	}
	tr := &updateTransition{
		FromBuild: req.FromBuild, ToBuild: req.ToBuild, Version: manifest.Payload.Version,
		ManifestPayloadSHA256: manifest.PayloadSHA256, SignerKeyID: manifest.SignerKeyID,
		Mode: s.allowlist.UpdateMode, Peer: acc.peer.Description,
		AgentSHA256: entry.Agent.SHA256, HelperSHA256: entry.Helper.SHA256,
		StartedAt: now.UTC().Format(time.RFC3339),
	}
	intentID := newAuditEntryID()
	record := updateRequestRecord{
		RequestID: req.RequestID, FrameSHA256: frameSHA,
		ManifestPayloadSHA256: req.ManifestPayloadSHA256,
		Outcome:               "accepted", AuditID: intentID, Transition: "installing",
		CreatedAt: now.UTC().Format(time.RFC3339),
	}
	// Reservation persists before any swap: a crash after
	// acceptance never causes a second, different install.
	persistErr := s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhasePrepared
		cur.Transition = tr
		cur.Requests = append(cur.Requests, record)
		cur.setManifestOutcome(req.ManifestPayloadSHA256, "installing")
		cur.sortRecords()
	})
	if persistErr != nil {
		s.markBroken(persistErr)
		s.applyRefuse(conn, base, started, req, rejection.CodeHelperRejected)
		return
	}
	intent := s.applyAuditEntry(base, EventIntent, "pending", "", "installing", tr.FromBuild, tr.ToBuild, tr.Mode, tr.ManifestPayloadSHA256, tr.SignerKeyID, started)
	intent.RequestID = req.RequestID
	intent.AuditID = intentID
	if err := s.audit.Write(intent); err != nil {
		s.markBroken(err)
		s.respond(conn, &helperipc.Response{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected,
			AuditID: intentID, CompletedAt: s.nowFn(),
		}, started)
		return
	}
	s.respond(conn, &helperipc.Response{
		Version: helperipc.Version, RequestID: req.RequestID,
		Status: helperipc.StatusOK, ReasonCode: "",
		AuditID: intentID, CompletedAt: s.nowFn(),
	}, started)
	go s.runInstall(*tr)
}

func recordedOutcomeStatus(outcome string) string {
	switch outcome {
	case "accepted", "installing", "committed":
		return helperipc.StatusOK
	case "rolled_back", "failed":
		return helperipc.StatusFailed
	default:
		return helperipc.StatusRejected
	}
}

// verifyHandoff runs pinned steps 1–9 over the handoff trio
// from helper trust material. Step 8's catalogue numeric gate
// is agent-side only (the helper has no catalogue state); the
// protocol minimum is enforced in the schema.
// Mirror high-water advances here on a valid mirror.
func (s *Server) verifyHandoff(req *helperipc.ApplyUpdateRequest, st updateState, now time.Time) (*updateverify.Manifest, *updateverify.ArtefactEntry, *rejection.Error) {
	handoffDir := filepath.Join(s.cfg.HandoffDir, req.ManifestPayloadSHA256)
	manifestPath := filepath.Join(handoffDir, paths.UpdateManifestFileName)
	envelope, err := readGuardedRegular(manifestPath, updateverify.MaxEnvelopeBytes)
	if err != nil {
		return nil, nil, rejection.New(rejection.CodeUpdateInvalid, "handoff manifest cannot be read")
	}
	mirror := s.loadUpdateMirror(now)
	emergencyEntries, emergencyMalformed := loadHelperEmergency(s.cfg.RevocationEmergencyPath)
	emergencySet := verify.EmergencyEntrySet(emergencyEntries, verify.RoleUpdate)
	mirrorStale := false
	if mirror.valid {
		if mirror.version < st.MirrorListVersion || (mirror.version == st.MirrorListVersion && st.MirrorListVersion != 0 && mirror.hash != st.MirrorPayloadSHA256) {
			mirrorStale = true
		}
	}
	query := func(keyID string, at time.Time) updateverify.RevocationDecision {
		revoked := false
		if mirror.valid {
			revoked = mirror.set.KeyRevoked(keyID)
		}
		revoked = revoked || emergencySet.KeyRevoked(keyID)
		stale := emergencyMalformed || mirrorStale || !mirror.valid || at.After(mirror.nextUpdate)
		return updateverify.RevocationDecision{Revoked: revoked, Stale: stale}
	}
	lookup := func(keyID string) (ed25519.PublicKey, updateverify.AnchorState) {
		return s.updateAnchorLookup(keyID, now)
	}
	manifest, rerr := updateverify.Verify(envelope, lookup, query, now)
	if rerr != nil {
		return nil, nil, rerr
	}
	if manifest.PayloadSHA256 != req.ManifestPayloadSHA256 {
		return nil, nil, rejection.New(rejection.CodeUpdateInvalid, "handoff manifest hash does not match the request")
	}
	if rerr := manifest.CheckAntiDowngrade(st.HighWaterBuild, st.FailedBuild); rerr != nil {
		return nil, nil, rerr
	}
	entry, ok := manifest.EntryFor(runtimeGOOS(), runtimeGOARCH())
	if !ok {
		return nil, nil, rejection.New(rejection.CodeUpdateInvalid, "manifest has no entry for this platform")
	}
	agentPath := filepath.Join(handoffDir, agentExeName())
	helperPath := filepath.Join(handoffDir, helperExeName())
	if rerr := entry.VerifyPairFiles(agentPath, helperPath); rerr != nil {
		return nil, nil, rerr
	}
	// Advance the mirror high-water on a valid, newer mirror.
	if mirror.valid && (mirror.version > st.MirrorListVersion || mirror.hash != st.MirrorPayloadSHA256) {
		_ = s.updateStore.mutate(func(cur *updateState) {
			cur.MirrorListVersion = mirror.version
			cur.MirrorPayloadSHA256 = mirror.hash
		})
	}
	return manifest, entry, nil
}

func readGuardedRegular(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("not a guarded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("oversize")
	}
	return data, nil
}

// --- install drive, watchdog, rollback (amendment D) ---

func (s *Server) healthWindow() time.Duration {
	if s.allowlist != nil && s.allowlist.UpdateHealthWindowSeconds > 0 {
		return time.Duration(s.allowlist.UpdateHealthWindowSeconds) * time.Second
	}
	return DefaultUpdateHealthWindowSeconds * time.Second
}

func (s *Server) runInstall(tr updateTransition) {
	ctx := context.Background()
	if err := s.install.preparePair(s.cfg.HandoffDir, tr); err != nil {
		s.failTransition(tr, "installing", rejection.CodeUpdateInvalid)
		return
	}
	if err := s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseSwapping
	}); err != nil {
		return
	}
	if err := s.install.swapToNew(tr); err != nil {
		_ = s.install.swapBack(tr)
		s.failTransition(tr, "installing", rejection.CodeUpdateInvalid)
		return
	}
	// Restart exactly the agent service; the new agent must
	// self-test and heartbeat inside the window.
	deadline := s.nowFn().Add(s.healthWindow())
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseAgentHealth
		if cur.Transition != nil {
			cur.Transition.DeadlineAt = deadline.UTC().Format(time.RFC3339)
		}
	})
	s.writeStatusMirror()
	s.restartService(ctx, agentServiceName)
	s.watchHealth(tr)
}

// failTransition records a failed outcome for a transition
// that never reached a health phase, without lowering the
// high-water mark.
func (s *Server) failTransition(tr updateTransition, transition, reason string) {
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseFailed
		cur.FailedBuild = tr.ToBuild
		cur.LastOutcome = "failed"
		cur.setManifestOutcome(tr.ManifestPayloadSHA256, "failed")
	})
	s.writeStatusMirror()
	s.writeApplyOutcome(tr, transition, helperipc.StatusFailed, reason)
}

// watchHealth polls the health marker until the persisted
// deadline. Marker in time during agent_health advances to
// helper_health and restarts this helper service (the new
// helper commits at startup). Deadline expiry rolls back.
func (s *Server) watchHealth(tr updateTransition) {
	for {
		st, corrupt := s.updateStore.snapshot()
		if corrupt || st.Transition == nil {
			return
		}
		cur := *st.Transition
		now := s.nowFn()
		deadline, _ := time.Parse(time.RFC3339, cur.DeadlineAt)
		switch st.Phase {
		case updatePhaseAgentHealth:
			if s.markerValid(cur, cur.ToBuild) {
				_ = s.updateStore.mutate(func(c *updateState) {
					c.Phase = updatePhaseHelperHealth
					if c.Transition != nil {
						c.Transition.DeadlineAt = now.Add(s.healthWindow()).UTC().Format(time.RFC3339)
					}
				})
				s.writeStatusMirror()
				s.restartService(context.Background(), helperServiceName)
				return
			}
			if !deadline.IsZero() && now.After(deadline) {
				s.rollbackFromWatchdog(cur, "health deadline expired before marker")
				return
			}
		case updatePhaseHelperHealth:
			// Only reachable if the self-restart failed or
			// this process is the previous helper in
			// rollback mode: the deadline governs.
			if !deadline.IsZero() && now.After(deadline) {
				if s.updateOwnBuild != cur.ToBuild {
					s.rollbackFromWatchdog(cur, "helper health deadline expired")
					return
				}
				// Own build is the new build: commit.
				s.commitTransition(cur)
				return
			}
		case updatePhaseRollingBack:
			if s.markerValid(cur, cur.FromBuild) {
				s.finishRolledBack(cur)
				return
			}
			if !deadline.IsZero() && now.After(deadline) {
				s.finishFailed(cur, rejection.CodeUpdateRollback)
				return
			}
		default:
			return
		}
		time.Sleep(200 * time.Millisecond)
		if s.isClosed() {
			return
		}
	}
}

func (s *Server) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// rollbackFromWatchdog swaps back to the retained pair,
// restarts the agent, and continues watching for the previous
// agent's marker under a fresh window.
func (s *Server) rollbackFromWatchdog(tr updateTransition, trigger string) {
	fmt.Fprintf(s.stderr, "sealrun-helper: update rollback (%s): %s\n", tr.ManifestPayloadSHA256[:min(12, len(tr.ManifestPayloadSHA256))], trigger)
	// Ftp: record the trigger in the status mirror via phase.
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseRollingBack
		if cur.Transition != nil {
			cur.Transition.DeadlineAt = s.nowFn().Add(s.healthWindow()).UTC().Format(time.RFC3339)
		}
	})
	s.writeStatusMirror()
	if err := s.install.swapBack(tr); err != nil {
		s.finishFailed(tr, rejection.CodeUpdateRollback)
		return
	}
	s.restartService(context.Background(), agentServiceName)
	s.watchHealth(tr)
}

func (s *Server) finishRolledBack(tr updateTransition) {
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseIdle
		cur.InstalledBuild = tr.FromBuild
		cur.FailedBuild = tr.ToBuild
		cur.LastOutcome = "rolled_back"
		cur.Transition = nil
		cur.setManifestOutcome(tr.ManifestPayloadSHA256, "rolled_back")
		for i := range cur.Requests {
			if cur.Requests[i].ManifestPayloadSHA256 == tr.ManifestPayloadSHA256 && cur.Requests[i].Outcome == "accepted" {
				cur.Requests[i].Outcome = "rolled_back"
				cur.Requests[i].ReasonCode = rejection.CodeUpdateRollback
				cur.Requests[i].Transition = "rolled_back"
			}
		}
	})
	s.writeStatusMirror()
	s.writeApplyOutcome(tr, "rolled_back", helperipc.StatusFailed, rejection.CodeUpdateRollback)
	s.cleanupHandoff(tr)
	// Restart the helper service so the retained previous
	// helper binary is the running forever-process when this
	// process is not already it.
	if s.updateOwnBuild != tr.FromBuild {
		s.restartService(context.Background(), helperServiceName)
	}
}

func (s *Server) finishFailed(tr updateTransition, reason string) {
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseFailed
		cur.FailedBuild = tr.ToBuild
		cur.LastOutcome = "failed"
		cur.setManifestOutcome(tr.ManifestPayloadSHA256, "failed")
		for i := range cur.Requests {
			if cur.Requests[i].ManifestPayloadSHA256 == tr.ManifestPayloadSHA256 && cur.Requests[i].Outcome == "accepted" {
				cur.Requests[i].Outcome = "failed"
				cur.Requests[i].ReasonCode = reason
				cur.Requests[i].Transition = "failed"
			}
		}
	})
	s.writeStatusMirror()
	s.writeApplyOutcome(tr, "failed", helperipc.StatusFailed, reason)
}

// commitTransition advances the high-water mark and records
// the committed outcome. Called by the new helper at startup
// (amendment D helper phase) and by the watchdog when the
// running helper is the new build.
func (s *Server) commitTransition(tr updateTransition) {
	_ = s.updateStore.mutate(func(cur *updateState) {
		if tr.ToBuild > cur.HighWaterBuild {
			cur.HighWaterBuild = tr.ToBuild
		}
		cur.InstalledBuild = tr.ToBuild
		cur.PreviousBuild = tr.FromBuild
		cur.Phase = updatePhaseIdle
		cur.LastOutcome = "committed"
		cur.Transition = nil
		cur.setManifestOutcome(tr.ManifestPayloadSHA256, "committed")
		for i := range cur.Requests {
			if cur.Requests[i].ManifestPayloadSHA256 == tr.ManifestPayloadSHA256 && cur.Requests[i].Outcome == "accepted" {
				cur.Requests[i].Outcome = "committed"
				cur.Requests[i].Transition = "committed"
			}
		}
	})
	s.writeStatusMirror()
	s.writeApplyOutcome(tr, "committed", helperipc.StatusOK, "")
	s.cleanupHandoff(tr)
	if s.install != nil {
		_ = s.install.cleanupAfterCommit(tr)
	}
}

func (s *Server) cleanupHandoff(tr updateTransition) {
	dir := filepath.Join(s.cfg.HandoffDir, tr.ManifestPayloadSHA256)
	// Refuse symlink directories; remove the trio naming only.
	if info, err := os.Lstat(dir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return
	}
	_ = os.RemoveAll(dir)
}

func (s *Server) writeApplyOutcome(tr updateTransition, transition, status, reason string) {
	base := baseEntry(tr.Peer, s.nowFn())
	entry := s.applyAuditEntry(base, EventOutcome, status, reason, transition, tr.FromBuild, tr.ToBuild, tr.Mode, tr.ManifestPayloadSHA256, tr.SignerKeyID, s.nowFn())
	if err := s.audit.Write(entry); err != nil {
		s.markBroken(err)
	}
}

// restartService restarts exactly one pinned Sealrun service
// through the merged backend. Outcome detail never leaves the
// helper; failures are logged without values.
func (s *Server) restartService(ctx context.Context, name string) {
	cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	outcome := s.controller.RestartService(cctx, name)
	if outcome.Kind != KindRestarted {
		fmt.Fprintf(s.stderr, "sealrun-helper: restart of %s did not complete (kind %d)\n", name, int(outcome.Kind))
	}
}

// markerValid reports whether the handoff health marker names
// the expected build and transition hash inside the window.
func (s *Server) markerValid(tr updateTransition, wantBuild uint64) bool {
	path := filepath.Join(s.cfg.HandoffDir, paths.HealthMarkerFileName)
	data, err := readGuardedRegular(path, 4<<10)
	if err != nil {
		return false
	}
	fields, ok := objectFields(data, map[string]bool{"build_number": true, "manifest_payload_sha256": true, "written_at": true})
	if !ok || len(fields) != 3 {
		return false
	}
	build, ok1 := strictUint64Field(fields["build_number"])
	hash, ok2 := strictStringField(fields["manifest_payload_sha256"])
	written, ok3 := strictStringField(fields["written_at"])
	if !ok1 || !ok2 || !ok3 || build != wantBuild || hash != tr.ManifestPayloadSHA256 {
		return false
	}
	when, err := time.Parse(time.RFC3339, written)
	if err != nil {
		return false
	}
	now := s.nowFn()
	if when.After(now.Add(120*time.Second)) || when.Before(now.Add(-s.healthWindow()-120*time.Second)) {
		return false
	}
	return true
}

// writeStatusMirror mirrors the authoritative state into the
// agent-readable helper-public directory (amendment C).
func (s *Server) writeStatusMirror() {
	if s.cfg.UpdateStatusPath == "" || s.updateStore == nil {
		return
	}
	st, corrupt := s.updateStore.snapshot()
	if corrupt {
		return
	}
	mirror := map[string]any{
		"format_version":          1,
		"phase":                   st.Phase,
		"high_water_build":        st.HighWaterBuild,
		"installed_build":         st.InstalledBuild,
		"previous_build":          st.PreviousBuild,
		"failed_build":            st.FailedBuild,
		"last_outcome":            st.LastOutcome,
		"from_build":              uint64(0),
		"to_build":                uint64(0),
		"version":                 "",
		"manifest_payload_sha256": "",
		"signer_key_id":           "",
		"mode":                    "",
		"deadline_at":             "",
		"updated_at":              s.nowFn().UTC().Format(time.RFC3339),
	}
	if st.Transition != nil {
		tr := st.Transition
		mirror["from_build"] = tr.FromBuild
		mirror["to_build"] = tr.ToBuild
		mirror["version"] = tr.Version
		mirror["manifest_payload_sha256"] = tr.ManifestPayloadSHA256
		mirror["signer_key_id"] = tr.SignerKeyID
		mirror["mode"] = tr.Mode
		mirror["deadline_at"] = tr.DeadlineAt
	}
	data, err := json.Marshal(mirror)
	if err != nil {
		return
	}
	data = append(data, '\n')
	dir := filepath.Dir(s.cfg.UpdateStatusPath)
	_ = os.MkdirAll(dir, 0o750)
	tmp, err := os.CreateTemp(dir, "update-status.json.tmp-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpName, s.cfg.UpdateStatusPath); err != nil {
		return
	}
	ok = true
	syncUpdateDir(dir)
}

// reconcileUpdateAtStartup implements amendment D/J startup
// behaviour for the helper: commit a finished helper-health
// transition, refuse a binary below the high-water mark, and
// leave health watches to the Serve watchdog goroutine.
func (s *Server) reconcileUpdateAtStartup() error {
	if s.updateStore == nil {
		return nil
	}
	st, corrupt := s.updateStore.snapshot()
	if !corrupt && s.updateOwnValid && s.updateOwnBuild < st.HighWaterBuild {
		// A committed transition in flight advances the mark
		// to this build first (own == to >= high-water), so
		// reaching here means a genuine under-high-water
		// binary (amendment J).
		if !(st.Transition != nil && st.Phase == updatePhaseHelperHealth && s.updateOwnBuild == st.Transition.ToBuild) {
			return fmt.Errorf("startup check failed (update): packaged build %d is below the high-water mark %d", s.updateOwnBuild, st.HighWaterBuild)
		}
	}
	if corrupt {
		return nil
	}
	if st.Transition == nil {
		return nil
	}
	tr := *st.Transition
	switch st.Phase {
	case updatePhaseHelperHealth:
		if s.updateOwnBuild == tr.ToBuild {
			s.commitTransition(tr)
		} else if s.install != nil {
			// The new helper never took over: roll back
			// synchronously at startup (the watchdog
			// resumes the previous-agent health watch).
			deadline, _ := time.Parse(time.RFC3339, tr.DeadlineAt)
			if !deadline.IsZero() && s.nowFn().After(deadline) {
				_ = s.updateStore.mutate(func(cur *updateState) {
					cur.Phase = updatePhaseRollingBack
					if cur.Transition != nil {
						cur.Transition.DeadlineAt = s.nowFn().Add(s.healthWindow()).UTC().Format(time.RFC3339)
					}
				})
				if err := s.install.swapBack(tr); err == nil {
					s.restartService(context.Background(), agentServiceName)
				}
				s.writeStatusMirror()
			}
		}
	case updatePhasePrepared, updatePhaseSwapping:
		// Crash between acceptance and health watch: reconcile
		// against the actual install state deterministically.
		go s.reconcileCrashedInstall(tr)
	}
	return nil
}

// reconcileCrashedInstall runs off startup goroutine: if the
// new pair is already current, resume the agent-health watch;
// otherwise abort the transition as failed without a swap.
func (s *Server) reconcileCrashedInstall(tr updateTransition) {
	if s.install == nil {
		return
	}
	current, err := s.install.currentBuild(tr)
	if err == nil && current == tr.ToBuild {
		deadline := s.nowFn().Add(s.healthWindow())
		_ = s.updateStore.mutate(func(cur *updateState) {
			cur.Phase = updatePhaseAgentHealth
			if cur.Transition != nil {
				cur.Transition.DeadlineAt = deadline.UTC().Format(time.RFC3339)
			}
		})
		s.writeStatusMirror()
		s.restartService(context.Background(), agentServiceName)
		s.watchHealth(tr)
		return
	}
	s.failTransition(tr, "failed", rejection.CodeUpdateInvalid)
}

// updateWatchdog resumes a health-phase watch after restart.
func (s *Server) updateWatchdog(ctx context.Context) {
	st, corrupt := s.updateStore.snapshot()
	if corrupt || st.Transition == nil {
		return
	}
	switch st.Phase {
	case updatePhaseAgentHealth, updatePhaseHelperHealth, updatePhaseRollingBack:
		s.watchHealth(*st.Transition)
	}
}

// runUpdateRollbackMode is the supervisor failure-hook entry
// (amendment D): the retained previous helper binary invoked
// as `sealrun-helper update-rollback`. Outside a health
// transition past its deadline it changes nothing and exits 0.
func runUpdateRollbackMode(stdout, stderr io.Writer) int {
	if stderr == nil {
		stderr = io.Discard
	}
	cfg, err := ProductionConfig()
	if err != nil {
		fmt.Fprintf(stderr, "sealrun-helper: update-rollback: configuration unavailable\n")
		return 1
	}
	cfg.Stderr = stderr
	s := &Server{cfg: *cfg, stderr: stderr, done: make(chan struct{})}
	s.nowFn = cfg.Now
	if s.nowFn == nil {
		s.nowFn = time.Now
	}
	if cfg.Controller != nil {
		s.controller = cfg.Controller
	} else {
		s.controller = &FailClosedController{Stderr: stderr}
	}
	if allowlist, lerr := LoadAllowlist(cfg.AllowlistPath); lerr == nil {
		s.allowlist = allowlist
	}
	s.updateOwnBuild, s.updateOwnValid = buildinfo.BuildNumberValue()
	ustore, uerr := loadUpdateState(cfg.UpdateStatePath, s.updateOwnBuild, s.updateOwnValid, s.nowFn)
	if uerr != nil || ustore == nil {
		return 0
	}
	s.updateStore = ustore
	st, corrupt := ustore.snapshot()
	if corrupt || st.Transition == nil {
		return 0
	}
	if st.Phase != updatePhaseAgentHealth && st.Phase != updatePhaseHelperHealth {
		return 0
	}
	tr := *st.Transition
	deadline, perr := time.Parse(time.RFC3339, tr.DeadlineAt)
	if perr != nil || !s.nowFn().After(deadline) {
		return 0
	}
	if cfg.InstallDir == "" {
		return 1
	}
	s.install = newInstallOps(*cfg)
	// Audit through the chained helper log.
	stateDir := filepath.Dir(cfg.StatePath)
	pubPath := cfg.AuditPublicKeyPath
	if pubPath == "" {
		pubPath = filepath.Join(stateDir, "audit-public-key.pub")
	}
	if priv, pub, _, kerr := loadOrCreateAuditSigningKey(stateDir, pubPath); kerr == nil {
		if alog, aerr := openAuditLog(cfg.AuditPath, priv, pub, s.nowFn); aerr == nil {
			s.audit = alog
			defer func() { _ = alog.Close() }()
		}
	}
	if s.audit == nil {
		return 1
	}
	_ = s.updateStore.mutate(func(cur *updateState) {
		cur.Phase = updatePhaseRollingBack
		if cur.Transition != nil {
			cur.Transition.DeadlineAt = s.nowFn().Add(s.healthWindow()).UTC().Format(time.RFC3339)
		}
	})
	s.writeStatusMirror()
	if err := s.install.swapBack(tr); err != nil {
		s.finishFailed(tr, rejection.CodeUpdateRollback)
		return 1
	}
	s.restartService(context.Background(), agentServiceName)
	s.watchHealth(tr)
	st2, corrupt2 := s.updateStore.snapshot()
	if !corrupt2 && st2.LastOutcome == "rolled_back" {
		s.restartService(context.Background(), helperServiceName)
		return 0
	}
	return 1
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
