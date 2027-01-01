package cataloguesync

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestStartupValidPublishedBeforeSync: a valid local catalogue is
// verified and published before any network activity, so the first
// heartbeat can truthfully report its version.
func TestStartupValidPublishedBeforeSync(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	_, catReqsBefore := e.fx.counts()

	s2 := e.newSyncerOn(t)
	s2.StartupLoad()
	if got := s2.CatalogueVersion(); got != 2 {
		t.Errorf("startup version = %d, want 2 published from file", got)
	}
	if snap := s2.Current(); snap == nil || snap.Version != 2 {
		t.Errorf("startup snapshot = %+v, want v2", snap)
	}
	_, catReqsAfter := e.fx.counts()
	if catReqsAfter != catReqsBefore {
		t.Errorf("startup load made %d catalogue requests, want 0 (local only)", catReqsAfter-catReqsBefore)
	}
}

// TestStartupMissingThenSync: missing file is version 0, no audit,
// and the first sync proceeds.
func TestStartupMissingThenSync(t *testing.T) {
	e := newEnv(t)
	e.syncer.StartupLoad()
	if e.syncer.Current() != nil || e.syncer.CatalogueVersion() != 0 {
		t.Fatalf("missing startup snapshot = %v, want nil/0", e.syncer.Current())
	}
	if events := readAuditEvents(t, e.auditPath()); len(events) != 0 {
		t.Errorf("missing startup audited %d entries, want 0", len(events))
	}
	if !strings.Contains(e.stderr.String(), "no usable catalogue") {
		t.Errorf("stderr lacks startup no-usable line: %q", e.stderr.String())
	}
	e.fx.serveEnvelope(e.envelopeV(t, 2))
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted || e.syncer.CatalogueVersion() != 2 {
		t.Fatalf("first sync after missing = %v v%d, want accepted v2", out.kind, e.syncer.CatalogueVersion())
	}
}

// TestStartupInvalidFileAuditsAndSyncProceeds: no snapshot, exactly
// one audit entry with the precise code, sync proceeds, nothing
// authorised meanwhile (no snapshot).
func TestStartupInvalidFileAuditsAndSyncProceeds(t *testing.T) {
	e := newEnv(t)
	// Tamper: valid envelope, payload swapped after signing.
	envV2 := e.envelopeV(t, 2)
	tampered := bytes.Replace(envV2, []byte("Mn0"), []byte("AAA"), 1)
	if bytes.Equal(tampered, envV2) {
		// Fallback tamper: flip a payload character generically.
		tampered = append([]byte(nil), envV2...)
		tampered[len(tampered)/2] ^= 0x01
	}
	if err := os.WriteFile(e.cataloguePath(), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	e.syncer.StartupLoad()
	if e.syncer.Current() != nil {
		t.Fatalf("invalid startup published a snapshot, want none")
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events) != 1 {
		t.Fatalf("startup audit events = %d, want exactly 1", len(events))
	}
	assertAuditShape(t, events[0], rejection.CodeCatalogueSignatureInvalid, 0, "")
	if !strings.Contains(e.stderr.String(), "catalogue_signature_invalid") {
		t.Errorf("stderr lacks rejection code: %q", e.stderr.String())
	}
	// Sync proceeds and can deliver the correct catalogue.
	e.fx.serveEnvelope(envV2)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted || e.syncer.CatalogueVersion() != 2 {
		t.Fatalf("sync after invalid startup = %v v%d, want accepted v2", out.kind, e.syncer.CatalogueVersion())
	}
}

// TestStartupStateAheadOfFileRepairedByRedelivery is the pinned
// crash-ordering case: state records v5, the file still holds v2.
// Startup must not serve the old file; re-delivery of v5 is
// idempotent acceptance that repairs the file without rewriting
// state.
func TestStartupStateAheadOfFileRepairedByRedelivery(t *testing.T) {
	e := newEnv(t)
	envV2 := e.acceptV2(t)
	_ = envV2
	// Advance state to v5 by hand (simulating the crash window),
	// leaving the v2 file in place.
	payloadV5 := payloadBytes(5, systemInfoCommands())
	shaV5 := payloadSHA256Hex(payloadV5)
	stateV5 := fmt.Sprintf(
		`{"last_accepted_version":5,"catalogue_sha256":%q,"signer_key_id":%q,"accepted_at":"2026-01-01T00:00:00Z"}`+"\n",
		shaV5, keyIDOf(e.catKey))
	if err := os.WriteFile(e.statePath(), []byte(stateV5), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(readAuditEvents(t, e.auditPath()))

	s2 := e.newSyncerOn(t)
	s2.StartupLoad()
	if s2.Current() != nil || s2.CatalogueVersion() != 0 {
		t.Fatalf("state-ahead startup published snapshot %v, want none (never serve the old file)", s2.Current())
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events)-before != 1 {
		t.Fatalf("startup audit delta = %d, want 1 rollback entry", len(events)-before)
	}
	assertAuditShape(t, events[len(events)-1], rejection.CodeCatalogueRollback, 2, keyIDOf(e.catKey))

	// Repair by re-delivery of the v5 envelope.
	envV5 := signEnvelope(t, e.catKey, payloadV5)
	e.fx.serveEnvelope(envV5)
	out := s2.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("repair attempt kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV5) {
		t.Errorf("file not repaired to v5 envelope")
	}
	if got := readFileOpt(e.statePath()); string(got) != stateV5 {
		t.Errorf("state rewritten on idempotent repair:\ngot  %s\nwant %s", got, stateV5)
	}
	if got := s2.CatalogueVersion(); got != 5 {
		t.Errorf("snapshot version = %d, want 5", got)
	}
}

// TestStartupCorruptStateFailClosed: publish nothing, audit
// catalogue_state_invalid, state byte-identical, every later
// acceptance fails closed the same way, state never reset.
func TestStartupCorruptStateFailClosed(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.cataloguePath(), e.envelopeV(t, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.statePath(), []byte("corrupt!"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.syncer.StartupLoad()
	if e.syncer.Current() != nil {
		t.Fatalf("corrupt-state startup published a snapshot, want none")
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events) != 1 {
		t.Fatalf("startup audit events = %d, want 1", len(events))
	}
	assertAuditShape(t, events[0], rejection.CodeCatalogueStateInvalid, 0, "")
	if got := readFileOpt(e.statePath()); string(got) != "corrupt!" {
		t.Errorf("state changed at startup: %q, want byte-identical corrupt file", got)
	}
	// Sync attempts keep failing closed; the heartbeat version
	// stays 0 (degraded but running).
	e.fx.serveEnvelope(e.envelopeV(t, 3))
	out := e.syncer.attempt(context.Background())
	if out.kind != kindRejected || out.reasonCode != rejection.CodeCatalogueStateInvalid {
		t.Fatalf("sync with corrupt state = %v/%q, want rejected catalogue_state_invalid", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.statePath()); string(got) != "corrupt!" {
		t.Errorf("state reset/repaired by sync: %q", got)
	}
	if got := e.syncer.CatalogueVersion(); got != 0 {
		t.Errorf("version = %d, want 0 with corrupt state", got)
	}
}

// TestStartupTrustMissingAuditsUnknownKey: a present file with no
// usable trust directory publishes nothing and audits the pinned
// catalogue_unknown_key path.
func TestStartupTrustMissingAuditsUnknownKey(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(e.cataloguePath(), e.envelopeV(t, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(e.trustDir); err != nil {
		t.Fatal(err)
	}
	e.syncer.StartupLoad()
	if e.syncer.Current() != nil {
		t.Fatalf("trust-missing startup published a snapshot, want none")
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	assertAuditShape(t, events[0], rejection.CodeCatalogueUnknownKey, 0, "")
}

// TestStartupMigratesLegacyConfigCatalogue pins amendment
// J' end to end: a catalogue present only at the legacy
// config location is atomically copied into the state
// directory at startup, verified like a synced one, and
// published; the legacy file remains. When a state
// catalogue already exists it is never overwritten.
func TestStartupMigratesLegacyConfigCatalogue(t *testing.T) {
	e := newEnv(t)
	envelope := e.envelopeV(t, 2)
	legacyPath := filepath.Join(e.configDir, paths.CatalogueFileName)
	if err := os.WriteFile(legacyPath, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.cataloguePath()); !os.IsNotExist(err) {
		t.Fatalf("state catalogue exists before migration (err %v)", err)
	}
	e.syncer.StartupLoad()
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Fatalf("startup version after migration = %d, want 2", got)
	}
	copied, err := os.ReadFile(e.cataloguePath())
	if err != nil || !bytes.Equal(copied, envelope) {
		t.Fatalf("migrated state catalogue differs (err %v)", err)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy catalogue deleted by migration: %v", err)
	}
	// No-overwrite: corrupt the legacy file now; a fresh
	// syncer's startup must keep publishing the state copy.
	if err := os.WriteFile(legacyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := e.newSyncerOn(t)
	s2.StartupLoad()
	if got := s2.CatalogueVersion(); got != 2 {
		t.Fatalf("second startup version = %d, want 2 from untouched state catalogue", got)
	}
	copied, _ = os.ReadFile(e.cataloguePath())
	if !bytes.Equal(copied, envelope) {
		t.Fatal("state catalogue changed on second startup")
	}
}
