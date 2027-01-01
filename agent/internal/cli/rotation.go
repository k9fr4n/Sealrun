// Rotation wiring for managed serve (issue #44): the
// per-role bootstrap providers, effective-set consultations
// for catalogue sync / job verification / operator anchors,
// and the renewal + trust-anchor loops started beside the
// managed loops. Bootstrap locations and formats are the
// merged per-role ones (amendment A); rotated bundles live
// under <state>/trust and are consulted per verification
// through the trustanchor store, never captured once.
package cli

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/checks"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/renewal"
	"github.com/sealrun/sealrun-agent/agent/internal/results"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
	"github.com/sealrun/sealrun-agent/agent/internal/trustsync"
	"github.com/sealrun/sealrun-agent/agent/internal/update"
)

// Active rotation loops for the running serve, reached by
// the transport ServeOptions hooks (built inside the
// catalogue factory, after the heartbeat loop exists).
// Cleared around every serve run.
var (
	activeRenewal      atomic.Pointer[renewal.Manager]
	activeTrust        atomic.Pointer[trustsync.Loop]
	activeRevStore     atomic.Pointer[revocation.Store]
	activeRevLoop      atomic.Pointer[revocation.Loop]
	revocationTerminal atomic.Bool
	// auditChainTerminal: a mid-run audit-chain break
	// (phase 3) stops admission and maps the serve exit to
	// 3 in the CLI finish path, like revocationTerminal.
	auditChainTerminal atomic.Bool
	// Signed-update coordinator published by the managed
	// factory; cleared around every serve run like the others.
	activeUpdateCoord atomic.Pointer[update.Coordinator]
	// updateWatchdogTerminal: the helper-health watchdog
	// deadline (amendment D) maps the serve exit to 1.
	updateWatchdogTerminal atomic.Bool
	// Local checks/events engine (issue #68), published by the
	// managed factory for the heartbeat hooks below.
	activeChecksEngine atomic.Pointer[checks.Engine]
	// Long-operation manager (issue #69), published likewise
	// for the operations_v1 heartbeat opt-in hook.
	activeOperations atomic.Pointer[operations.Manager]
)

// revocationRevokedFn is the shared role+key revocation
// query threaded through ServeOptions/ServeDeps closures
// (issue #45): it consults the factory-published store.
func revocationRevokedFn(role, keyID string) bool {
	st := activeRevStore.Load()
	if st == nil {
		return false
	}
	(*st).MaybeReloadEmergency()
	return (*st).IsKeyRevoked(role, keyID)
}

func revocationSerialFn(serialCanon string) bool {
	st := activeRevStore.Load()
	if st == nil {
		return false
	}
	(*st).MaybeReloadEmergency()
	return (*st).IsServerCertRevoked(serialCanon)
}

func rotationRevocationHints(hints transport.RevocationVersions) {
	if l := activeRevLoop.Load(); l != nil {
		(*l).OnRevocationHints(map[string]uint64{
			verify.RoleCatalogue:  hints.Catalogue,
			verify.RoleJobSigning: hints.JobSigning,
			verify.RoleOperator:   hints.Operator,
			verify.RoleUpdate:     hints.Update,
			verify.RoleCA:         hints.CA,
		})
	}
}

func rotationBeforeHeartbeat(ctx context.Context) {
	if m := activeRenewal.Load(); m != nil {
		m.CheckDue(ctx)
	}
}

func rotationBundleHints(hints transport.TrustBundleVersions) {
	if l := activeTrust.Load(); l != nil {
		l.OnTrustBundleHints(hints)
	}
}

func clearRotationHooks() {
	activeRenewal.Store(nil)
	activeTrust.Store(nil)
	activeRevStore.Store(nil)
	activeRevLoop.Store(nil)
	activeUpdateCoord.Store(nil)
	activeChecksEngine.Store(nil)
	activeOperations.Store(nil)
	revocationTerminal.Store(false)
	auditChainTerminal.Store(false)
	updateWatchdogTerminal.Store(false)
}

func rotationUpdateHint(hint transport.UpdateHint) {
	if c := activeUpdateCoord.Load(); c != nil {
		(*c).OnHint(hint)
	}
}

func rotationHeartbeatSuccess() {
	if c := activeUpdateCoord.Load(); c != nil {
		(*c).OnHeartbeatSuccess()
	}
	// Issue #68 amended pin J: a successful heartbeat is the
	// recorded successful exchange for server_contact_age.
	if e := activeChecksEngine.Load(); e != nil {
		(*e).RecordContactSuccess()
	}
}

func rotationEventsOptIn(optIn bool) {
	if e := activeChecksEngine.Load(); e != nil {
		(*e).RecordOptIn(optIn)
	}
}

func rotationOperationsOptIn(optIn bool) {
	if m := activeOperations.Load(); m != nil {
		(*m).SetOptedIn(optIn)
	}
}

// rotationWiring bundles the per-role bootstrap and
// effective-set consultations for one managed serve.
type rotationWiring struct {
	deps    transport.ServeDeps
	pre     *managedPreflight
	store   trustanchor.Store
	holder  *transport.Holder
	staleMu atomic.Bool

	// Revocation wiring (issue #45), built in startLoops.
	revStore   *revocation.Store
	revLoop    *revocation.Loop
	revCancel  context.CancelFunc
	serialGate *transport.SerialRevocationGate
}

func newRotationWiring(deps transport.ServeDeps, pre *managedPreflight) *rotationWiring {
	w := &rotationWiring{deps: deps, pre: pre, store: trustanchor.Store{StateDir: deps.StateDir}, serialGate: deps.SerialGate}
	w.holder = deps.Holder
	if w.holder == nil {
		if client, ok := deps.Client.(*transport.Client); ok && client != nil {
			w.holder = transport.NewHolder(transport.Snapshot{
				Client:      client,
				Material:    deps.Material,
				SigningKey:  pre.identity.PrivateKey,
				SignerKeyID: pre.identity.Fingerprint,
			})
		}
	}
	return w
}

// bootstrapFor returns the version-0 effective set for a
// role from its merged bootstrap source (amendment A). A
// missing or malformed bootstrap yields the empty set:
// bundles can never create the first anchor of a role,
// and the merged loaders keep failing closed on their own
// paths.
func (w *rotationWiring) bootstrapFor(role string) trustanchor.EffectiveSet {
	switch role {
	case trustanchor.RoleCatalogue:
		store, err := catalogue.LoadTrustStore(filepath.Join(w.deps.ConfigDir, paths.TrustDirName))
		if err != nil {
			return trustanchor.NewEffectiveSet(nil)
		}
		return trustanchor.CatalogueBootstrap(store)
	case trustanchor.RoleJobSigning:
		return trustanchor.JobSigningBootstrap(w.pre.jobPub)
	case trustanchor.RoleOperator:
		store, _ := operatorauth.LoadAnchors(filepath.Join(w.deps.ConfigDir, paths.OperatorTrustFileName))
		return trustanchor.AnchorsBootstrap(store)
	case trustanchor.RoleUpdate:
		store, _ := operatorauth.LoadAnchorsForRole(filepath.Join(w.deps.ConfigDir, paths.UpdateTrustFileName), operatorauth.RoleUpdate)
		return trustanchor.AnchorsBootstrap(store)
	case trustanchor.RoleCA:
		data, err := readCappedRegularFile(filepath.Join(paths.EnrolmentDir(w.deps.StateDir), "ca-bundle.pem"), 24<<10)
		if err != nil {
			return trustanchor.NewEffectiveSet(nil)
		}
		certs, err := trustanchor.ParseCertBundle(data, 8)
		if err != nil {
			return trustanchor.NewEffectiveSet(nil)
		}
		return trustanchor.CABundleBootstrap(certs)
	default:
		return trustanchor.NewEffectiveSet(nil)
	}
}

// effectiveCatalogueTrustStore supplies the catalogue
// trust store per sync attempt: the merged .pub loader
// while no bundle is accepted (exact merged failure
// codes), else the bundle entries usable now (expired
// anchors excluded, so no new catalogue is accepted under
// an expired catalogue key).
func (w *rotationWiring) effectiveCatalogueTrustStore() (*catalogue.TrustStore, error) {
	if w.store.BundleVersion(trustanchor.RoleCatalogue) == 0 {
		return catalogue.LoadTrustStore(filepath.Join(w.deps.ConfigDir, paths.TrustDirName))
	}
	set, err := w.store.Effective(trustanchor.RoleCatalogue, w.bootstrapFor(trustanchor.RoleCatalogue))
	if err != nil {
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "rotation trust state is corrupt")
	}
	now := time.Now()
	if w.deps.Now != nil {
		now = w.deps.Now()
	}
	var keys []ed25519.PublicKey
	for _, e := range set.Entries() {
		if e.PublicKey != nil && e.UsableAt(now) {
			keys = append(keys, e.PublicKey)
		}
	}
	if len(keys) == 0 {
		return nil, rejection.New(rejection.CodeCatalogueUnknownKey, "no usable catalogue anchor")
	}
	return catalogue.NewTrustStoreFromKeys(keys), nil
}

// jobSigningKeys is the jobs.JobSigningProvider: the
// effective job-signing set per batch.
func (w *rotationWiring) jobSigningKeys() []jobs.JobSigningKey {
	set, err := w.store.Effective(trustanchor.RoleJobSigning, w.bootstrapFor(trustanchor.RoleJobSigning))
	if err != nil {
		return nil // fail closed: every job is job_unknown_key
	}
	var out []jobs.JobSigningKey
	for _, e := range set.Entries() {
		if e.PublicKey == nil {
			continue
		}
		out = append(out, jobs.JobSigningKey{
			KeyID:       e.KeyID,
			PublicKey:   e.PublicKey,
			NotBefore:   e.NotBefore,
			NotAfter:    e.NotAfter,
			HasWindow:   e.HasWindow,
			Retiring:    e.Retiring(),
			RetireAfter: e.RetireAfter,
		})
	}
	return out
}

// catalogueAnchorWindow is the jobs grace provider.
func (w *rotationWiring) catalogueAnchorWindow(keyID string) (jobs.AnchorWindow, bool) {
	set, err := w.store.Effective(trustanchor.RoleCatalogue, w.bootstrapFor(trustanchor.RoleCatalogue))
	if err != nil {
		return jobs.AnchorWindow{}, false
	}
	e, ok := set.Lookup(keyID)
	if !ok || !e.HasWindow {
		return jobs.AnchorWindow{}, false
	}
	return jobs.AnchorWindow{NotBefore: e.NotBefore, NotAfter: e.NotAfter, HasWindow: true}, true
}

// operatorAnchorLoader is the poller's per-batch loader:
// the merged file loader while no operator bundle is
// accepted; afterwards the effective bundle set with the
// amendment E 30-day freshness bound (only once a first
// bundle has been accepted) failing sensitive work closed.
func (w *rotationWiring) operatorAnchorLoader() *operatorauth.AnchorStore {
	now := time.Now()
	if w.deps.Now != nil {
		now = w.deps.Now()
	}
	if w.store.BundleVersion(trustanchor.RoleOperator) == 0 {
		store, err := operatorauth.LoadAnchors(filepath.Join(w.deps.ConfigDir, paths.OperatorTrustFileName))
		if err != nil {
			fmt.Fprintf(w.deps.Stderr, "sealrun serve: %s: operator trust store is invalid; sensitive work disabled\n", rejection.CodeOf(err))
		}
		return store
	}
	if _, stale := w.store.OperatorFreshnessBound(now); stale {
		if w.staleMu.CompareAndSwap(false, true) {
			fmt.Fprintf(w.deps.Stderr, "sealrun serve: operator trust bundle stale (30d); sensitive work disabled\n")
		}
		return operatorauth.NewInvalidAnchorStore()
	}
	w.staleMu.Store(false)
	set, err := w.store.Effective(trustanchor.RoleOperator, w.bootstrapFor(trustanchor.RoleOperator))
	if err != nil {
		fmt.Fprintf(w.deps.Stderr, "sealrun serve: %s: operator rotation state is corrupt; sensitive work disabled\n", rejection.CodeTrustStoreInvalid)
		return operatorauth.NewInvalidAnchorStore()
	}
	var anchors []operatorauth.Anchor
	for _, e := range set.Entries() {
		if e.PublicKey == nil {
			continue
		}
		a := operatorauth.Anchor{
			Role:      operatorauth.RoleOperator,
			KeyID:     e.KeyID,
			PublicKey: e.PublicKey,
			Revoked:   e.Revoked,
			Status:    e.Status,
		}
		if e.HasWindow {
			a.NotBeforeText = e.NotBefore.UTC().Format(time.RFC3339)
			a.NotAfterText = e.NotAfter.UTC().Format(time.RFC3339)
		}
		if e.RetireAfter != nil {
			a.RetireAfterText = e.RetireAfter.UTC().Format(time.RFC3339)
		}
		anchors = append(anchors, a)
	}
	return operatorauth.NewAnchorStore(anchors)
}

// signerProvider supplies the holder's current signing
// key per Enqueue (amendment I).
func (w *rotationWiring) signerProvider() (ed25519.PrivateKey, error) {
	if w.holder == nil {
		return w.pre.identity.PrivateKey, nil
	}
	snap := w.holder.Get()
	if len(snap.SigningKey) != ed25519.PrivateKeySize {
		return nil, rejection.New(rejection.CodeIdentityInvalid, "managed identity is invalid: signing key unavailable")
	}
	return snap.SigningKey, nil
}

// queuePubProvider supplies every acceptable queue signer
// pubkey: the holder's current signer plus the retiring
// generation's public key during overlap.
func (w *rotationWiring) queuePubProvider() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	if w.holder != nil {
		if snap := w.holder.Get(); len(snap.SigningKey) == ed25519.PrivateKeySize {
			if pub, _, err := results.ValidateSigningKey(snap.SigningKey); err == nil {
				out = append(out, pub)
			}
		}
	}
	if gen, err := identity.LoadGeneration(w.deps.StateDir); err == nil {
		if gen.PreviousPublicKey != nil {
			out = append(out, gen.PreviousPublicKey)
		}
	}
	out = append(out, w.pre.identity.PublicKey)
	return out
}

// startLoops builds the renewal manager and trust-anchor
// loop for this serve and publishes the active hooks.
func (w *rotationWiring) startLoops(loop *managedLoop) (renewalMgr *renewal.Manager, trustLoop *trustsync.Loop, revLoop *revocation.Loop, err error) {
	if w.holder == nil {
		return nil, nil, nil, nil
	}
	revLoop, err = w.startRevocation()
	if err != nil {
		return nil, nil, nil, err
	}
	renewalMgr, err = renewal.NewManager(renewal.Config{
		StateDir:    w.deps.StateDir,
		AgentConfig: w.deps.Config,
		Holder:      w.holder,
		Store:       w.store,
		Audit:       w.deps.Audit,
		Provider:    loop,
		Stderr:      w.deps.Stderr,
		Now:         w.deps.Now,
		BackoffRand: w.deps.BackoffRand,
		JitterRand:  w.deps.JitterRand,
		RevocationGuard: func(serialCanon, machineID string) bool {
			if w.revStore == nil {
				return false
			}
			w.revStore.MaybeReloadEmergency()
			return w.revStore.CheckOwnCertificate(serialCanon, machineID)
		},
		OnOwnRevoked: func() {
			serial, machineID, ok := w.ownCertInfo()
			if ok && w.revStore != nil {
				w.revStore.MarkOwnRevoked(serial, machineID)
			}
		},
		SerialGate: w.serialGate,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	trustLoop, err = trustsync.NewLoop(trustsync.Config{
		StateDir:    w.deps.StateDir,
		AgentConfig: w.deps.Config,
		Holder:      w.holder,
		Store:       w.store,
		Bootstrap:   w.bootstrapFor,
		Audit:       w.deps.Audit,
		Stderr:      w.deps.Stderr,
		Now:         w.deps.Now,
		BackoffRand: w.deps.BackoffRand,
		JitterRand:  w.deps.JitterRand,
		GracePeriod: w.deps.GracePeriod,
		SerialGate:  w.serialGate,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	activeRenewal.Store(renewalMgr)
	activeTrust.Store(trustLoop)
	return renewalMgr, trustLoop, revLoop, nil
}

// revocationLookup resolves an envelope keyid against the
// union of effective anchor sets (issue #45 phase 1 step
// 2): usable entries only, Ed25519 public keys (for ca, the
// certificate's Ed25519 key).
func (w *rotationWiring) revocationLookup(keyID string) (ed25519.PublicKey, string, bool) {
	now := time.Now()
	if w.deps.Now != nil {
		now = w.deps.Now()
	}
	for _, role := range trustanchor.Roles {
		set, err := w.store.Effective(role, w.bootstrapFor(role))
		if err != nil {
			continue
		}
		e, ok := set.Lookup(keyID)
		if !ok || !e.UsableAt(now) {
			continue
		}
		if e.PublicKey != nil && len(e.PublicKey) == ed25519.PublicKeySize {
			return e.PublicKey, role, true
		}
		if e.Certificate != nil {
			if pub, isEd := e.Certificate.PublicKey.(ed25519.PublicKey); isEd && len(pub) == ed25519.PublicKeySize {
				return pub, role, true
			}
		}
	}
	return nil, "", false
}

// ownCertInfo supplies the active certificate identity for
// revocation terminality checks (amendment F).
func (w *rotationWiring) ownCertInfo() (string, string, bool) {
	cert, machineID, err := identity.ActiveCertificate(w.deps.StateDir)
	if err != nil || cert == nil {
		return "", "", false
	}
	return verify.CanonicalSerialInt(cert.SerialNumber), machineID, true
}

func (w *rotationWiring) onRevocationTerminal() {
	revocationTerminal.Store(true)
	if w.revCancel != nil {
		w.revCancel()
	}
}

// revocationVersions reports accepted revocation list
// versions for the heartbeat request (amendment H).
func (w *rotationWiring) revocationVersions() transport.RevocationVersions {
	if w.revStore == nil {
		return transport.RevocationVersions{}
	}
	v := w.revStore.Versions()
	return transport.RevocationVersions{
		Catalogue:  v[verify.RoleCatalogue],
		JobSigning: v[verify.RoleJobSigning],
		Operator:   v[verify.RoleOperator],
		Update:     v[verify.RoleUpdate],
		CA:         v[verify.RoleCA],
	}
}

// startRevocation builds the revocation store and fetch
// loop (issue #45): the store loads (or creates on first
// serve) persisted state with its audit writer, and the
// loop is published for heartbeat hints.
func (w *rotationWiring) startRevocation() (*revocation.Loop, error) {
	store := revocation.NewStore(revocation.Config{
		StateDir:   w.deps.StateDir,
		ConfigDir:  w.deps.ConfigDir,
		Audit:      w.deps.Audit,
		Stderr:     w.deps.Stderr,
		Now:        w.deps.Now,
		Lookup:     w.revocationLookup,
		OwnCert:    w.ownCertInfo,
		OnTerminal: w.onRevocationTerminal,
	})
	if err := store.LoadOrCreate(); err != nil {
		// Corrupt state: fail closed but keep serving
		// (heartbeat/fetch continue); one audit entry per
		// startup attempt (amendment C).
		if w.deps.Audit != nil {
			now := time.Now()
			if w.deps.Now != nil {
				now = w.deps.Now()
			}
			_ = w.deps.Audit.Write(audit.Event{
				SchemaVersion:  2,
				TS:             now.UTC().Format(time.RFC3339Nano),
				Event:          audit.EventRejection,
				ParameterNames: []string{},
				Status:         "rejected",
				ReasonCode:     rejection.CodeTrustStoreInvalid,
				ExitCode:       3,
				AgentVersion:   buildinfo.Version,
			})
		}
		fmt.Fprintf(w.deps.Stderr, "sealrun serve: %s: revocation state is corrupt; admission stopped\n", rejection.CodeTrustStoreInvalid)
	}
	w.revStore = store
	activeRevStore.Store(store)
	if store.OwnFlagged() {
		revocationTerminal.Store(true)
	}
	loop, err := revocation.NewLoop(revocation.LoopConfig{
		Store:       store,
		Holder:      w.holder,
		AgentConfig: w.deps.Config,
		Audit:       w.deps.Audit,
		Stderr:      w.deps.Stderr,
		Now:         w.deps.Now,
		BackoffRand: w.deps.BackoffRand,
		JitterRand:  w.deps.JitterRand,
		GracePeriod: w.deps.GracePeriod,
	})
	if err != nil {
		return nil, err
	}
	w.revLoop = loop
	activeRevLoop.Store(loop)
	return loop, nil
}

// bundleVersions reports accepted bundle versions for the
// heartbeat request (amendment H).
func (w *rotationWiring) bundleVersions() transport.TrustBundleVersions {
	versions := w.store.Versions()
	return transport.TrustBundleVersions{
		Catalogue:  versions[trustanchor.RoleCatalogue],
		JobSigning: versions[trustanchor.RoleJobSigning],
		Operator:   versions[trustanchor.RoleOperator],
		Update:     versions[trustanchor.RoleUpdate],
		CA:         versions[trustanchor.RoleCA],
	}
}

func readCappedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("rotation: %s is not a readable capped file", filepath.Base(path))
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
		return nil, fmt.Errorf("rotation: %s is oversize", filepath.Base(path))
	}
	return data, nil
}
