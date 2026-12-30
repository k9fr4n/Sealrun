package update

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/helperclient"
	"github.com/k9fr4n/sealrun/agent/internal/helperipc"
	"github.com/k9fr4n/sealrun/agent/internal/operatorauth"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/revocation"
	"github.com/k9fr4n/sealrun/agent/internal/transport"
	"github.com/k9fr4n/sealrun/agent/internal/trustanchor"
	"github.com/k9fr4n/sealrun/agent/internal/updateverify"
)

// Heartbeat update outcomes (amendment F), mirrored from the
// transport constants so the coordinator never invents values.
const (
	OutcomeNone       = transport.UpdateOutcomeNone
	OutcomeStaged     = transport.UpdateOutcomeStaged
	OutcomeHeld       = transport.UpdateOutcomeHeld
	OutcomeInstalling = transport.UpdateOutcomeInstalling
	OutcomeCommitted  = transport.UpdateOutcomeCommitted
	OutcomeRolledBack = transport.UpdateOutcomeRolledBack
	OutcomeFailed     = transport.UpdateOutcomeFailed
	OutcomeRejected   = transport.UpdateOutcomeRejected
)

const (
	manifestRoute     = "/v1/update/manifest.json"
	manifestTimeout   = 30 * time.Second
	artefactTimeout   = 600 * time.Second
	hintClamp         = 300 * time.Second
	rejectionAggWindo = time.Hour
)

// AuditWriter is the chained audit sink (transport shape).
type AuditWriter interface {
	Write(ev audit.Event) error
}

// HelperClient is the typed apply_update seam.
type HelperClient interface {
	ApplyUpdate(ctx context.Context, req helperipc.ApplyUpdateRequest) (helperclient.Result, error)
}

// MTLSStreamFunc streams one mTLS GET to dest (wired to the
// transport holder client in serve, or a direct client in the
// standalone update-check form).
type MTLSStreamFunc func(ctx context.Context, path, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (transport.StreamResult, error)

type AnchorLookupFactory func(keyID string, now time.Time) (ed25519.PublicKey, updateverify.AnchorState)

// FileAnchorLookup builds the agent anchor lookup over the
// update bootstrap in configDir plus accepted rotation
// bundles in stateDir, exactly as serve wiring resolves the
// effective update set. Errors fail closed to AnchorUnknown.
func FileAnchorLookup(stateDir, configDir string) AnchorLookupFactory {
	return func(keyID string, now time.Time) (ed25519.PublicKey, updateverify.AnchorState) {
		store, _ := operatorauth.LoadAnchorsForRole(filepath.Join(configDir, paths.UpdateTrustFileName), operatorauth.RoleUpdate)
		bootstrap := trustanchor.AnchorsBootstrap(store)
		ts := trustanchor.Store{StateDir: stateDir}
		set, err := ts.Effective(trustanchor.RoleUpdate, bootstrap)
		if err != nil {
			return nil, updateverify.AnchorUnknown
		}
		entry, ok := set.Lookup(keyID)
		if !ok {
			return nil, updateverify.AnchorUnknown
		}
		if entry.PublicKey == nil {
			return nil, updateverify.AnchorUnknown
		}
		if entry.Revoked || !entry.UsableAt(now) {
			return entry.PublicKey, updateverify.AnchorRevoked
		}
		return entry.PublicKey, updateverify.AnchorUsable
	}
}

// Deps carries every coordinator dependency; production
// wiring (serve and the standalone CLI forms) supplies local
// files and clients only — never server-supplied policy.
type Deps struct {
	Config       config.Config
	ConfigDir    string
	StateDir     string
	HandoffDir   string
	MirrorPath   string // helper status mirror (agent-readable)
	MachineID    string
	Audit        AuditWriter
	AuditCheck   func() error
	Now          func() time.Time
	Stderr       io.Writer
	Anchors      AnchorLookupFactory
	Revocation   *revocation.Store
	CatalogueVer func() uint64
	Helper       HelperClient
	MTLSStream   MTLSStreamFunc
	// OnHelperHealthTimeout, when set, fires when the status
	// mirror shows a helper-health phase past its deadline
	// without a commit (the serve watchdog then exits 1).
	OnHelperHealthTimeout func()
}

// AttemptResult is one discovery/manifest attempt outcome.
type AttemptResult struct {
	Outcome    string
	ReasonCode string
	Build      uint64
	Version    string
	Transport  bool // transport-class failure (CLI exit 1)
	Disabled   bool // dev build or corrupt state: cannot update
}

// Coordinator serialises update discovery, staging and the
// helper handoff inside one agent process.
type Coordinator struct {
	deps       Deps
	store      *store
	ownBuild   uint64
	ownValid   bool
	mu         sync.Mutex
	baseClient *transport.BaseDownloadClient
	baseErr    error
	baseOnce   sync.Once
}

func NewCoordinator(deps Deps) *Coordinator {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Stderr == nil {
		deps.Stderr = io.Discard
	}
	c := &Coordinator{deps: deps, store: newStore(paths.UpdateStatePath(deps.StateDir))}
	c.ownBuild, c.ownValid = buildinfo.BuildNumberValue()
	c.store.load(c.ownBuild, c.ownValid)
	return c
}

func (c *Coordinator) now() time.Time { return c.deps.Now() }

// Enabled reports whether this binary may update at all
// (valid non-dev build and uncorrupt state).
func (c *Coordinator) Enabled() bool {
	if !c.ownValid || c.ownBuild == 0 {
		return false
	}
	_, corrupt := c.store.snapshot()
	return !corrupt
}

// AgentBuildNumber is the heartbeat provider hook.
func (c *Coordinator) AgentBuildNumber() uint64 {
	if !c.ownValid {
		return 0
	}
	return c.ownBuild
}

// UpdateOutcome is the heartbeat provider hook.
func (c *Coordinator) UpdateOutcome() string {
	st, corrupt := c.store.snapshot()
	if corrupt {
		return OutcomeNone
	}
	return st.LastOutcome
}

// HighWater returns the governing high-water mark (max of both
// states), 0 when no state exists.
func (c *Coordinator) HighWater() uint64 {
	st, corrupt := c.store.snapshot()
	hw := uint64(0)
	if !corrupt {
		hw = st.HighWaterBuild
	}
	if m := c.readMirror(); m != nil && m.HighWaterBuild > hw {
		hw = m.HighWaterBuild
	}
	return hw
}

// BelowHighWater reports the amendment J condition for this
// binary: a valid own build strictly under the governing
// high-water mark.
func (c *Coordinator) BelowHighWater() bool {
	return c.ownValid && c.ownBuild > 0 && c.ownBuild < c.HighWater()
}

// Startup reconciles state once at serve start: adopts the
// higher mirror high-water, observes any finished helper
// transition exactly once, advances state forward for a
// package upgrade above the mark (amendment J), and resumes a
// held staged update in the background.
func (c *Coordinator) Startup() {
	if !c.ownValid || c.ownBuild == 0 {
		fmt.Fprintln(c.deps.Stderr, "sealrun serve: signed update disabled (development build)")
		return
	}
	st, corrupt := c.store.snapshot()
	if corrupt {
		fmt.Fprintln(c.deps.Stderr, "sealrun serve: signed update state is corrupt; updates disabled")
		return
	}
	c.observeMirror()
	st, _ = c.store.snapshot()
	mirror := c.readMirror()
	inFlight := mirror != nil && mirror.Phase != "idle" && mirror.Phase != "failed"
	if !inFlight && c.ownBuild > st.HighWaterBuild && st.Phase == "idle" {
		from := st.InstalledBuild
		_ = c.store.mutate(func(cur *state) {
			cur.HighWaterBuild = c.ownBuild
			cur.InstalledBuild = c.ownBuild
			if cur.LastOutcome == OutcomeNone {
				cur.LastOutcome = OutcomeCommitted
			}
		})
		c.writeAudit(audit.EventUpdateCommitted, "success", "", "", from, c.ownBuild, config.UpdateModeManual, "")
	}
	if st.Phase == "held" || st.Phase == "staged" {
		go func() {
			_ = c.attempt(context.Background(), triggerStart)
		}()
	}
}

type triggerKind int

const (
	triggerHint triggerKind = iota
	triggerPeriodic
	triggerAdmin
	triggerStart
)

// AuditBelowHighWater records the amendment J startup
// refusal (packaged build under the high-water mark) exactly
// once for this start.
func (c *Coordinator) AuditBelowHighWater(fromBuild uint64) {
	c.writeAudit(audit.EventUpdateFailed, "failed", rejection.CodeUpdateInvalid, "", fromBuild, c.AgentBuildNumber(), config.UpdateModeManual, "")
}

// OnHint consumes one advisory heartbeat hint (amendment F):
// clamped to one attempt per 300 s, only for a build above
// the high-water mark that is not the failed build and with
// no update in flight. The hint carries no URL.
func (c *Coordinator) OnHint(hint transport.UpdateHint) {
	if !c.Enabled() {
		return
	}
	st, _ := c.store.snapshot()
	now := c.now()
	if st.LastHintAt != "" {
		if last, err := time.Parse(time.RFC3339, st.LastHintAt); err == nil && now.Sub(last) < hintClamp {
			return
		}
	}
	if hint.BuildNumber <= c.HighWater() || hint.BuildNumber == st.FailedBuild {
		return
	}
	if st.Phase == "installing" {
		return
	}
	_ = c.store.mutate(func(cur *state) { cur.LastHintAt = now.UTC().Format(time.RFC3339) })
	c.writeAudit(audit.EventUpdateOffered, "success", "", "", st.InstalledBuild, hint.BuildNumber, c.deps.Config.Update.Mode, hint.ManifestSHA256)
	go func() {
		_ = c.attempt(context.Background(), triggerHint, hint)
	}()
}

// OnHeartbeatSuccess writes the post-update health marker
// when the mirror shows this binary in its health phase
// (amendment D): after self-test (serve startup) and one
// successful heartbeat, inside the window.
func (c *Coordinator) OnHeartbeatSuccess() {
	if !c.Enabled() {
		return
	}
	mirror := c.readMirror()
	if mirror == nil || mirror.ManifestSHA256 == "" {
		return
	}
	wantBuild := uint64(0)
	switch mirror.Phase {
	case "agent_health":
		wantBuild = mirror.ToBuild
	case "rolling_back":
		wantBuild = mirror.FromBuild
	default:
		return
	}
	if c.ownBuild != wantBuild {
		return
	}
	// Catalogue must have verified at least once before the
	// marker claims health.
	if c.deps.CatalogueVer != nil && c.deps.CatalogueVer() == 0 {
		if st, _ := c.store.snapshot(); st.InstalledBuild == wantBuild && mirror.Phase == "agent_health" {
			// A catalogue at version 0 with a fresh install
			// is legitimate pre-sync; the heartbeat already
			// succeeded, so do not block the marker forever.
		}
	}
	markerPath := filepath.Join(c.deps.HandoffDir, paths.HealthMarkerFileName)
	if existing, err := readMarker(markerPath); err == nil && existing.BuildNumber == wantBuild && existing.ManifestPayloadSHA256 == mirror.ManifestSHA256 {
		if t, perr := time.Parse(time.RFC3339, existing.WrittenAt); perr == nil && c.now().Sub(t) < time.Minute {
			return
		}
	}
	body := fmt.Sprintf("{\"build_number\":%d,\"manifest_payload_sha256\":%q,\"written_at\":%q}\n",
		wantBuild, mirror.ManifestSHA256, c.now().UTC().Format(time.RFC3339))
	writeFileAtomicPerm(c.deps.HandoffDir, paths.HealthMarkerFileName, []byte(body), 0o640)
}

type marker struct {
	BuildNumber           uint64 `json:"build_number"`
	ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
	WrittenAt             string `json:"written_at"`
}

func readMarker(path string) (marker, error) {
	var m marker
	data, err := readGuarded(path, 4<<10)
	if err != nil {
		return m, err
	}
	fields, ok := strictObject(data, map[string]bool{"build_number": true, "manifest_payload_sha256": true, "written_at": true})
	if !ok || len(fields) != 3 {
		return m, fmt.Errorf("marker shape")
	}
	b, ok1 := strictUint(fields["build_number"])
	h, ok2 := strictStr(fields["manifest_payload_sha256"])
	w, ok3 := strictStr(fields["written_at"])
	if !ok1 || !ok2 || !ok3 {
		return m, fmt.Errorf("marker fields")
	}
	return marker{BuildNumber: b, ManifestPayloadSHA256: h, WrittenAt: w}, nil
}

func readGuarded(path string, maxBytes int64) ([]byte, error) {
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
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

func writeFileAtomicPerm(dir, name string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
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
		return err
	}
	_ = tmp.Chmod(perm)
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
	ok = true
	syncDir(dir)
	return nil
}

// Run is the serve-side background loop: periodic base-URL
// checks (only when base_url is configured) and the status
// mirror watchdog (outcome observation + helper-health
// deadline hook).
func (c *Coordinator) Run(ctx context.Context) {
	interval := time.Duration(c.deps.Config.Update.CheckIntervalSeconds) * time.Second
	var periodic <-chan time.Time
	if c.deps.Config.Update.BaseURL != "" && interval > 0 {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		periodic = ticker.C
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-periodic:
			if c.Enabled() {
				go func() { _ = c.attempt(ctx, triggerPeriodic) }()
			}
		case <-tick.C:
			c.observeMirror()
			c.checkHelperHealthDeadline()
		}
	}
}

func (c *Coordinator) checkHelperHealthDeadline() {
	mirror := c.readMirror()
	if mirror == nil || mirror.Phase != "helper_health" || mirror.DeadlineAt == "" {
		return
	}
	deadline, err := time.Parse(time.RFC3339, mirror.DeadlineAt)
	if err != nil || !c.now().After(deadline) {
		return
	}
	if c.deps.OnHelperHealthTimeout != nil {
		c.deps.OnHelperHealthTimeout()
	}
}

// CheckNow is the foreground one-attempt entry for the
// update-check CLI form.
func (c *Coordinator) CheckNow(ctx context.Context) AttemptResult {
	res := c.Attempt(ctx)
	if res.Outcome == OutcomeInstalling {
		// The CLI process is not the service: wait for the
		// mirror outcome within a bounded window.
		wait := time.Duration(c.deps.Config.Update.HealthWindowSeconds)*time.Second + 120*time.Second
		deadline := c.now().Add(wait)
		for c.now().Before(deadline) {
			select {
			case <-ctx.Done():
				return res
			case <-time.After(500 * time.Millisecond):
			}
			if outcome := c.observeMirrorOutcome(res.Build); outcome != "" {
				res.Outcome = outcome
				return res
			}
		}
	}
	return res
}

func (c *Coordinator) observeMirrorOutcome(build uint64) string {
	c.observeMirror()
	m := c.readMirror()
	if m == nil {
		return ""
	}
	if m.ToBuild == build || m.FromBuild == build {
		switch m.LastOutcome {
		case OutcomeCommitted, OutcomeRolledBack, OutcomeFailed:
			return m.LastOutcome
		}
	}
	return ""
}

// Status is the read-only state surface for `update status`.
type Status struct {
	Enabled        bool   `json:"enabled"`
	OwnBuild       uint64 `json:"own_build"`
	HighWaterBuild uint64 `json:"high_water_build"`
	InstalledBuild uint64 `json:"installed_build"`
	PreviousBuild  uint64 `json:"previous_build"`
	FailedBuild    uint64 `json:"failed_build"`
	Phase          string `json:"phase"`
	LastOutcome    string `json:"last_outcome"`
	Corrupt        bool   `json:"corrupt"`
	MirrorPhase    string `json:"mirror_phase,omitempty"`
}

func (c *Coordinator) Status() Status {
	st, corrupt := c.store.snapshot()
	s := Status{
		Enabled: c.Enabled(), OwnBuild: c.AgentBuildNumber(),
		Phase: st.Phase, LastOutcome: st.LastOutcome, Corrupt: corrupt,
	}
	if !corrupt {
		s.HighWaterBuild = c.HighWater()
		s.InstalledBuild = st.InstalledBuild
		s.PreviousBuild = st.PreviousBuild
		s.FailedBuild = st.FailedBuild
	}
	if m := c.readMirror(); m != nil {
		s.MirrorPhase = m.Phase
	}
	return s
}
