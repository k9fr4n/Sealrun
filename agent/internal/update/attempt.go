package update

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

// writeAudit appends exactly one pinned-carriage update entry.
func (c *Coordinator) writeAudit(event, status, reason, signer string, fromBuild, toBuild uint64, mode, hash string, versionOpt ...string) {
	agentVersion := buildinfo.Version
	if len(versionOpt) > 0 && versionOpt[0] != "" {
		agentVersion = versionOpt[0]
	}
	if mode != "manual" && mode != "auto" {
		mode = "manual"
	}
	exitCode := 0
	switch status {
	case "rejected":
		exitCode = 3
	case "failed":
		exitCode = 1
	}
	ev := audit.Event{
		SchemaVersion:    audit.SchemaVersion,
		TS:               c.now().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            event,
		CommandID:        audit.UpdateCommandID(updateTransitionOf(event), fromBuild, toBuild, mode),
		CatalogueVersion: 0,
		SignerKeyID:      signer,
		ParameterNames:   append([]string(nil), auditUpdateParameterNames...),
		ParametersSHA256: hash,
		Status:           status,
		ReasonCode:       reason,
		ExitCode:         exitCode,
		DurationMs:       0,
		AgentVersion:     agentVersion,
	}
	if c.deps.Audit != nil {
		_ = c.deps.Audit.Write(ev)
	}
}

var auditUpdateParameterNames = []string{"build_number", "from_build", "manifest_payload_sha256", "mode", "version"}

func updateTransitionOf(event string) string {
	return strings.TrimPrefix(event, "update_")
}

// Attempt runs one discovery attempt (hint triggers arrive via
// OnHint goroutines; the CLI form calls Attempt directly).
func (c *Coordinator) Attempt(ctx context.Context) AttemptResult {
	return c.AttemptWithHint(ctx, nil)
}

func (c *Coordinator) AttemptWithHint(ctx context.Context, hint *transport.UpdateHint) AttemptResult {
	trigger := triggerAdmin
	if hint != nil {
		trigger = triggerHint
	}
	return c.attempt(ctx, trigger, hintValue(hint))
}

func hintValue(h *transport.UpdateHint) transport.UpdateHint {
	if h == nil {
		return transport.UpdateHint{}
	}
	return *h
}

func (c *Coordinator) attempt(ctx context.Context, trigger triggerKind, hints ...transport.UpdateHint) AttemptResult {
	var hint *transport.UpdateHint
	if len(hints) > 0 && hints[0].BuildNumber != 0 {
		h := hints[0]
		hint = &h
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, corrupt := c.store.snapshot()
	if !c.ownValid || c.ownBuild == 0 {
		return AttemptResult{Outcome: OutcomeRejected, ReasonCode: rejection.CodeUpdateInvalid, Disabled: true}
	}
	if corrupt {
		return AttemptResult{Outcome: OutcomeRejected, ReasonCode: rejection.CodeUpdateInvalid, Disabled: true}
	}
	if st.Phase == "installing" {
		return AttemptResult{Outcome: OutcomeInstalling}
	}
	// Resume path: a held/staged update is re-verified from
	// its staged manifest before any install step resumes.
	if trigger == triggerStart && st.Transition != nil && (st.Phase == "held" || st.Phase == "staged") {
		if res, handled := c.resumeStaged(ctx, st); handled {
			return res
		}
		st, _ = c.store.snapshot()
	}
	_ = c.store.mutate(func(cur *state) {
		cur.LastAttemptAt = c.now().UTC().Format(time.RFC3339)
	})
	res, manifest, entry, staged := c.fetchAndVerify(ctx, hint)
	if manifest == nil {
		return res
	}
	_ = staged
	return c.policyAndInstall(ctx, manifest, entry, st)
}

// fetchAndVerify downloads the manifest, runs steps 1–8,
// stages artefacts, and runs step 9. On success it returns
// the manifest and platform entry; the caller audits staged
// and runs the policy gate.
func (c *Coordinator) fetchAndVerify(ctx context.Context, hint *transport.UpdateHint) (AttemptResult, *updateverify.Manifest, *updateverify.ArtefactEntry, bool) {
	st, _ := c.store.snapshot()
	updateDir := filepath.Join(c.deps.StateDir, paths.UpdateDirName)
	if err := ensureDir(updateDir); err != nil {
		return AttemptResult{Outcome: OutcomeRejected, ReasonCode: rejection.CodeUpdateInvalid, Transport: true}, nil, nil, false
	}
	tmpManifest := filepath.Join(updateDir, "manifest.download")
	tres := c.fetchTo(ctx, manifestRoute, updateverify.MaxEnvelopeBytes, manifestTimeout, "application/json", tmpManifest, true)
	if tres.err != nil {
		st2, _ := c.store.snapshot()
		key := "fetch"
		var hb uint64
		if hint != nil {
			key = fmt.Sprintf("hint:%d", hint.BuildNumber)
			hb = hint.BuildNumber
		}
		res := c.reject(rejection.CodeUpdateInvalid, key, st2.InstalledBuild, hb, "", "", "")
		res.Transport = true
		return res, nil, nil, false
	}
	envelope, err := readGuarded(tmpManifest, updateverify.MaxEnvelopeBytes)
	if err != nil {
		res := c.rejectTransport(st, hint)
		return res, nil, nil, false
	}
	manifest, rerr := c.verifyManifest(envelope)
	if rerr != nil {
		key := fmt.Sprintf("nohash:%s", rerr.Code)
		var hb uint64
		hash := ""
		if hint != nil {
			key = hint.ManifestSHA256
			hash = hint.ManifestSHA256
			hb = hint.BuildNumber
		}
		return c.reject(rerr.Code, key, st.InstalledBuild, hb, hash, "", ""), nil, nil, false
	}
	if hint != nil && manifest.PayloadSHA256 != hint.ManifestSHA256 {
		return c.reject(rejection.CodeUpdateInvalid, hint.ManifestSHA256, st.InstalledBuild, hint.BuildNumber, hint.ManifestSHA256, manifest.SignerKeyID, manifest.Payload.Version), nil, nil, false
	}
	// Step 6: anti-downgrade against the governing high-water.
	highWater := c.HighWater()
	failedBuild := st.FailedBuild
	if m := c.readMirror(); m != nil && m.FailedBuild > failedBuild {
		failedBuild = m.FailedBuild
	}
	if rerr := manifest.CheckAntiDowngrade(highWater, failedBuild); rerr != nil {
		return c.reject(rerr.Code, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version), nil, nil, false
	}
	entry, ok := manifest.EntryFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return c.reject(rejection.CodeUpdateInvalid, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version), nil, nil, false
	}
	var catalogueVersion uint64
	if c.deps.CatalogueVer != nil {
		catalogueVersion = c.deps.CatalogueVer()
	}
	if rerr := manifest.CheckCompatibility(catalogueVersion); rerr != nil {
		return c.reject(rerr.Code, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version), nil, nil, false
	}
	// Stage: move the manifest into staging-<build> and fetch
	// both artefacts streaming with exact-size bounds.
	stagingDir := paths.UpdateStagingDir(c.deps.StateDir, manifest.Payload.BuildNumber)
	if err := c.prepareStagingDir(stagingDir, manifest.PayloadSHA256); err != nil {
		res := c.rejectTransport(st, hint)
		return res, nil, nil, false
	}
	if err := copyFileSync(tmpManifest, filepath.Join(stagingDir, paths.UpdateManifestFileName), 0o600); err != nil {
		res := c.rejectTransport(st, hint)
		return res, nil, nil, false
	}
	agentDest := filepath.Join(stagingDir, agentStagedName())
	helperDest := filepath.Join(stagingDir, helperStagedName())
	if tres := c.fetchTo(ctx, artefactRoute(entry.Agent.URL), entry.Agent.SizeBytes, artefactTimeout, "application/octet-stream", agentDest, false); tres.err != nil {
		_ = os.Remove(agentDest)
		_ = os.Remove(helperDest)
		res := c.reject(rejection.CodeUpdateInvalid, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version)
		res.Transport = true
		return res, nil, nil, false
	}
	if tres := c.fetchTo(ctx, artefactRoute(entry.Helper.URL), entry.Helper.SizeBytes, artefactTimeout, "application/octet-stream", helperDest, false); tres.err != nil {
		_ = os.Remove(agentDest)
		_ = os.Remove(helperDest)
		res := c.reject(rejection.CodeUpdateInvalid, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version)
		res.Transport = true
		return res, nil, nil, false
	}
	if rerr := entry.VerifyPairFiles(agentDest, helperDest); rerr != nil {
		return c.reject(rerr.Code, manifest.PayloadSHA256, st.InstalledBuild, manifest.Payload.BuildNumber, manifest.PayloadSHA256, manifest.SignerKeyID, manifest.Payload.Version), nil, nil, false
	}
	return AttemptResult{}, manifest, entry, true
}

func (c *Coordinator) verifyManifest(envelope []byte) (*updateverify.Manifest, *rejection.Error) {
	if c.deps.Anchors == nil {
		return nil, rejection.New(rejection.CodeUpdateInvalid, "update anchors are not provisioned")
	}
	now := c.now()
	return updateverify.Verify(envelope, func(keyID string) (ed25519.PublicKey, updateverify.AnchorState) {
		return c.deps.Anchors(keyID, now)
	}, func(keyID string, at time.Time) updateverify.RevocationDecision {
		if c.deps.Revocation == nil {
			return updateverify.RevocationDecision{Stale: true}
		}
		d := c.deps.Revocation.CheckUpdateKey(keyID, at)
		return updateverify.RevocationDecision{Revoked: d.Revoked, Stale: d.Stale}
	}, now)
}

func (c *Coordinator) rejectTransport(st state, hint *transport.UpdateHint) AttemptResult {
	key := "fetch"
	var hb uint64
	if hint != nil {
		key = fmt.Sprintf("hint:%d", hint.BuildNumber)
		hb = hint.BuildNumber
	}
	res := c.reject(rejection.CodeUpdateInvalid, key, st.InstalledBuild, hb, "", "", "")
	res.Transport = true
	return res
}

// reject audits (with one-hour aggregation) and records the
// rejected outcome. Identical rejections inside the window
// are counted in state without a new audit entry.
func (c *Coordinator) reject(code, key string, fromBuild, toBuild uint64, hash, signer, version string) AttemptResult {
	now := c.now()
	st, _ := c.store.snapshot()
	aggregated := false
	if st.Rejection != nil && st.Rejection.Key == key && st.Rejection.ReasonCode == code {
		if first, err := time.Parse(time.RFC3339, st.Rejection.FirstAt); err == nil && now.Sub(first) < rejectionAggWindo {
			aggregated = true
		}
	}
	_ = c.store.mutate(func(cur *state) {
		cur.LastOutcome = OutcomeRejected
		if aggregated {
			cur.Rejection.Count++
			cur.Rejection.LastAt = now.UTC().Format(time.RFC3339)
		} else {
			cur.Rejection = &rejectionAgg{Key: key, ReasonCode: code, Count: 1, FirstAt: now.UTC().Format(time.RFC3339), LastAt: now.UTC().Format(time.RFC3339)}
		}
	})
	if !aggregated {
		c.writeAudit(audit.EventUpdateRejected, "rejected", code, signer, fromBuild, toBuild, c.deps.Config.Update.Mode, hash, version)
	}
	return AttemptResult{Outcome: OutcomeRejected, ReasonCode: code, Build: toBuild, Version: version}
}

func (c *Coordinator) prepareStagingDir(dir, manifestHash string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("staging dir is not a directory")
		}
		// Reuse only when its manifest matches this attempt.
		if existing, err := readGuarded(filepath.Join(dir, paths.UpdateManifestFileName), updateverify.MaxEnvelopeBytes); err == nil {
			if m, rerr := c.verifyManifest(existing); rerr == nil && m.PayloadSHA256 == manifestHash {
				return nil
			}
		}
		for _, name := range []string{paths.UpdateManifestFileName, agentStagedName(), helperStagedName()} {
			_ = os.Remove(filepath.Join(dir, name))
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func (c *Coordinator) resumeStaged(ctx context.Context, st state) (AttemptResult, bool) {
	tr := st.Transition
	stagingDir := paths.UpdateStagingDir(c.deps.StateDir, tr.ToBuild)
	envelope, err := readGuarded(filepath.Join(stagingDir, paths.UpdateManifestFileName), updateverify.MaxEnvelopeBytes)
	if err != nil {
		return AttemptResult{}, false
	}
	manifest, rerr := c.verifyManifest(envelope)
	if rerr != nil || manifest.PayloadSHA256 != tr.ManifestPayloadSHA256 {
		return AttemptResult{}, false
	}
	entry, ok := manifest.EntryFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return AttemptResult{}, false
	}
	if rerr := manifest.CheckAntiDowngrade(c.HighWater(), st.FailedBuild); rerr != nil {
		return AttemptResult{}, false
	}
	if rerr := entry.VerifyPairFiles(filepath.Join(stagingDir, agentStagedName()), filepath.Join(stagingDir, helperStagedName())); rerr != nil {
		return AttemptResult{}, false
	}
	return c.policyAndInstall(ctx, manifest, entry, st), true
}

// policyAndInstall runs step 10 (policy) and step 11
// (audit-chain health), audits staged, holds or installs.
func (c *Coordinator) policyAndInstall(ctx context.Context, manifest *updateverify.Manifest, entry *updateverify.ArtefactEntry, st state) AttemptResult {
	mode := c.deps.Config.Update.Mode
	hash := manifest.PayloadSHA256
	signer := manifest.SignerKeyID
	version := manifest.Payload.Version
	build := manifest.Payload.BuildNumber
	from := st.InstalledBuild
	// Staged is audited once the pair is verified on disk.
	c.writeAudit(audit.EventUpdateStaged, "success", "", signer, from, build, mode, hash, version)
	tr := &transition{FromBuild: from, ToBuild: build, Version: version, ManifestPayloadSHA256: hash, SignerKeyID: signer, Mode: mode}
	hold := func() AttemptResult {
		_ = c.store.mutate(func(cur *state) {
			cur.Phase = "held"
			cur.Transition = tr
			cur.LastOutcome = OutcomeHeld
		})
		c.writeAudit(audit.EventUpdateHeld, "success", "", signer, from, build, mode, hash, version)
		return AttemptResult{Outcome: OutcomeHeld, Build: build, Version: version}
	}
	if c.deps.Config.Update.PinnedBuild > 0 && build > uint64(c.deps.Config.Update.PinnedBuild) {
		return hold()
	}
	if mode == config.UpdateModeManual {
		approvalPath := paths.UpdateApprovalPath(c.deps.ConfigDir)
		_, state2 := updateverify.LoadApproval(approvalPath, version, build, hash, c.now())
		if state2 != updateverify.ApprovalMatched {
			return hold()
		}
	}
	if c.deps.AuditCheck != nil {
		if err := c.deps.AuditCheck(); err != nil {
			return c.reject(rejection.CodeAuditChainInvalid, hash, from, build, hash, signer, version)
		}
	}
	// Installing: persist before the handoff copy.
	_ = c.store.mutate(func(cur *state) {
		cur.Phase = "installing"
		cur.Transition = tr
		cur.LastOutcome = OutcomeInstalling
	})
	c.writeAudit(audit.EventUpdateInstalling, "success", "", signer, from, build, mode, hash, version)
	if err := c.copyToHandoff(manifest, entry); err != nil {
		_ = c.store.mutate(func(cur *state) {
			cur.Phase = "held"
			cur.LastOutcome = OutcomeRejected
		})
		res := c.reject(rejection.CodeUpdateInvalid, hash, from, build, hash, signer, version)
		res.Transport = true
		return res
	}
	if c.deps.Helper == nil {
		res := c.reject(rejection.CodeHelperUnavailable, hash, from, build, hash, signer, version)
		_ = c.store.mutate(func(cur *state) { cur.Phase = "held" })
		return res
	}
	requestID, err := helperipc.NewUUIDv4()
	if err != nil {
		res := c.reject(rejection.CodeUpdateInvalid, hash, from, build, hash, signer, version)
		res.Transport = true
		return res
	}
	hres, herr := c.deps.Helper.ApplyUpdate(ctx, helperipc.ApplyUpdateRequest{
		Version:               helperipc.Version,
		RequestID:             requestID,
		Operation:             helperipc.OperationApplyUpdate,
		MachineID:             c.deps.MachineID,
		ManifestPayloadSHA256: hash,
		FromBuild:             from,
		ToBuild:               build,
		DeadlineAt:            c.now().Add(25 * time.Second),
	})
	if herr != nil {
		_ = c.store.mutate(func(cur *state) {
			cur.Phase = "held"
			cur.LastOutcome = OutcomeRejected
		})
		res := c.reject(rejection.CodeHelperUnavailable, hash, from, build, hash, signer, version)
		return res
	}
	if hres.Status != helperipc.StatusOK {
		code := hres.ReasonCode
		switch code {
		case rejection.CodeUpdateInvalid, rejection.CodeTrustAnchorRevoked, rejection.CodeHelperRejected, rejection.CodeAuditChainInvalid:
		default:
			code = rejection.CodeHelperRejected
		}
		_ = c.store.mutate(func(cur *state) {
			cur.Phase = "held"
			cur.LastOutcome = OutcomeRejected
		})
		return c.reject(code, hash, from, build, hash, signer, version)
	}
	return AttemptResult{Outcome: OutcomeInstalling, Build: build, Version: version}
}

func (c *Coordinator) copyToHandoff(manifest *updateverify.Manifest, entry *updateverify.ArtefactEntry) error {
	hash := manifest.PayloadSHA256
	stagingDir := paths.UpdateStagingDir(c.deps.StateDir, manifest.Payload.BuildNumber)
	finalDir := filepath.Join(c.deps.HandoffDir, hash)
	if info, err := os.Lstat(finalDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("handoff dir is not a directory")
		}
		if rerr := entry.VerifyPairFiles(filepath.Join(finalDir, agentHandoffName()), filepath.Join(finalDir, helperHandoffName())); rerr == nil {
			return nil
		}
		for _, name := range []string{paths.UpdateManifestFileName, agentHandoffName(), helperHandoffName()} {
			_ = os.Remove(filepath.Join(finalDir, name))
		}
	}
	if err := os.MkdirAll(c.deps.HandoffDir, 0o770); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(c.deps.HandoffDir, ".handoff-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	copies := []struct{ src, dst string }{
		{filepath.Join(stagingDir, paths.UpdateManifestFileName), filepath.Join(tmpDir, paths.UpdateManifestFileName)},
		{filepath.Join(stagingDir, agentStagedName()), filepath.Join(tmpDir, agentHandoffName())},
		{filepath.Join(stagingDir, helperStagedName()), filepath.Join(tmpDir, helperHandoffName())},
	}
	for _, cp := range copies {
		if err := copyFileSync(cp.src, cp.dst, 0o644); err != nil {
			return err
		}
	}
	if rerr := entry.VerifyPairFiles(copies[1].dst, copies[2].dst); rerr != nil {
		return fmt.Errorf("handoff copy verification failed")
	}
	syncDir(tmpDir)
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return err
	}
	cleanup = false
	syncDir(c.deps.HandoffDir)
	return nil
}

type fetchOutcome struct{ err error }

func (c *Coordinator) fetchTo(ctx context.Context, route string, maxBytes int64, timeout time.Duration, accept, dest string, isManifest bool) fetchOutcome {
	if err := ensureDir(filepath.Dir(dest)); err != nil {
		return fetchOutcome{err: err}
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fetchOutcome{err: err}
	}
	defer func() { _ = f.Close() }()
	var res transport.StreamResult
	var ferr error
	if c.deps.Config.Update.BaseURL != "" {
		base := strings.TrimSuffix(c.deps.Config.Update.BaseURL, "/")
		res, ferr = c.baseFetch(ctx, base+route, accept, maxBytes, timeout, f)
	} else {
		if c.deps.MTLSStream == nil {
			return fetchOutcome{err: fmt.Errorf("mTLS streaming client is not wired")}
		}
		res, ferr = c.deps.MTLSStream(ctx, route, accept, maxBytes, timeout, f)
	}
	if ferr != nil {
		return fetchOutcome{err: ferr}
	}
	if err := f.Sync(); err != nil {
		return fetchOutcome{err: err}
	}
	if res.StatusCode != http.StatusOK {
		return fetchOutcome{err: fmt.Errorf("unexpected status %d", res.StatusCode)}
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return fetchOutcome{err: fmt.Errorf("unsupported content encoding")}
	}
	ct := res.Header.Get("Content-Type")
	media := strings.TrimSpace(strings.Split(ct, ";")[0])
	want := "application/octet-stream"
	if isManifest {
		want = "application/json"
	}
	if media != want {
		return fetchOutcome{err: fmt.Errorf("unexpected content type")}
	}
	if maxBytes == updateverify.MaxArtefactBytes || !isManifest {
		// exact-size is enforced by the pair hash check; the
		// stream cap already bounded the write.
		_ = res
	}
	return fetchOutcome{}
}

func (c *Coordinator) baseFetch(ctx context.Context, rawURL, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (transport.StreamResult, error) {
	c.baseOnce.Do(func() {
		c.baseClient, c.baseErr = transport.NewBaseDownloadClient(c.deps.Config)
	})
	if c.baseErr != nil {
		return transport.StreamResult{}, c.baseErr
	}
	return c.baseClient.StreamGetURL(ctx, rawURL, accept, maxBytes, timeout, dest)
}

func artefactRoute(rel string) string {
	if strings.HasPrefix(rel, "/") {
		return rel
	}
	return "/v1/update/" + rel
}

func agentStagedName() string {
	if runtime.GOOS == "windows" {
		return paths.UpdateAgentExeFileName
	}
	return paths.UpdateAgentFileName
}

func helperStagedName() string {
	if runtime.GOOS == "windows" {
		return paths.UpdateHelperExeFileName
	}
	return paths.UpdateHelperFileName
}

func agentHandoffName() string  { return agentStagedName() }
func helperHandoffName() string { return helperStagedName() }

func ensureDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path is not a directory")
		}
		return nil
	}
	return os.MkdirAll(dir, 0o700)
}

func copyFileSync(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
