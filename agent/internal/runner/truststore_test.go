package runner

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Post-rotation catalogue trust (regression): after a trust
// bundle rotates the catalogue anchor, the catalogue on disk
// is signed by the successor key while the bootstrap trust
// directory still holds only the predecessor. Managed
// execution must verify against the effective anchor set
// (via TrustStoreFunc), or every job breaks with
// catalogue_unknown_key after rotation. Standalone bootstrap
// semantics (nil provider) are unchanged.
func TestRunJobTrustStoreFuncUsesEffectiveAnchors(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.otherPriv)
	f.writeDefaultPolicy(t)
	fake := &fakeCommand{id: "system.info", data: map[string]any{"os": "test"}}

	// Without the effective provider the successor-signed
	// catalogue is unknown to the bootstrap directory.
	plain := New(f.config(registryWith(t, fake), "{}"))
	out := plain.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCatalogueUnknownKey)
	assertNotExecuted(t, fake)

	// With the effective provider (successor anchor) the
	// same catalogue verifies and the job executes once.
	successor := catalogue.NewTrustStoreFromKeys([]ed25519.PublicKey{pubOf(f.otherPriv)})
	cfg := f.config(registryWith(t, fake), "{}")
	cfg.TrustStoreFunc = func() (*catalogue.TrustStore, error) { return successor, nil }
	effective := New(cfg)
	out = effective.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "success", 0, "")
	if out.SignerKeyID != catalogue.KeyID(pubOf(f.otherPriv)) {
		t.Errorf("signer = %q, want successor %q", out.SignerKeyID, catalogue.KeyID(pubOf(f.otherPriv)))
	}
	if fake.calls.Load() != 1 {
		t.Errorf("calls = %d, want exactly 1 execution after rotation", fake.calls.Load())
	}
}
