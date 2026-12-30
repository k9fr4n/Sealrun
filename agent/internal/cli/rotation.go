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

	"github.com/k9fr4n/sealrun/agent/internal/catalogue"
	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/jobs"
	"github.com/k9fr4n/sealrun/agent/internal/operatorauth"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/renewal"
	"github.com/k9fr4n/sealrun/agent/internal/results"
	"github.com/k9fr4n/sealrun/agent/internal/transport"
	"github.com/k9fr4n/sealrun/agent/internal/trustanchor"
	"github.com/k9fr4n/sealrun/agent/internal/trustsync"
)

// Active rotation loops for the running serve, reached by
// the transport ServeOptions hooks (built inside the
// catalogue factory, after the heartbeat loop exists).
// Cleared around every serve run.
var (
	activeRenewal atomic.Pointer[renewal.Manager]
	activeTrust   atomic.Pointer[trustsync.Loop]
)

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
}

// rotationWiring bundles the per-role bootstrap and
// effective-set consultations for one managed serve.
type rotationWiring struct {
	deps    transport.ServeDeps
	pre     *managedPreflight
	store   trustanchor.Store
	holder  *transport.Holder
	staleMu atomic.Bool
}

func newRotationWiring(deps transport.ServeDeps, pre *managedPreflight) *rotationWiring {
	w := &rotationWiring{deps: deps, pre: pre, store: trustanchor.Store{StateDir: deps.StateDir}}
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
func (w *rotationWiring) startLoops(loop *managedLoop) (renewalMgr *renewal.Manager, trustLoop *trustsync.Loop, err error) {
	if w.holder == nil {
		return nil, nil, nil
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
	})
	if err != nil {
		return nil, nil, err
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
	})
	if err != nil {
		return nil, nil, err
	}
	activeRenewal.Store(renewalMgr)
	activeTrust.Store(trustLoop)
	return renewalMgr, trustLoop, nil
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
