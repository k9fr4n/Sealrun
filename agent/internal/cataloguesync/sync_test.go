package cataloguesync

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestValidNewerCatalogueAcceptedInstalledSwapped covers the main
// positive path: verified, installed byte-for-byte, swapped,
// reported by the heartbeat provider, state advanced, no audit.
func TestValidNewerCatalogueAcceptedInstalledSwapped(t *testing.T) {
	e := newEnv(t)
	envV2 := e.envelopeV(t, 2)
	e.fx.serveEnvelope(envV2)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV2) {
		t.Errorf("catalogue.json bytes differ from served envelope")
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(e.cataloguePath())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("catalogue.json perm = %o, want 0600 on Linux", info.Mode().Perm())
		}
	}
	payload := payloadBytes(2, systemInfoCommands())
	wantSHA := payloadSHA256Hex(payload)
	stateBytes := readFileOpt(e.statePath())
	var state struct {
		LastAcceptedVersion uint64 `json:"last_accepted_version"`
		CatalogueSHA256     string `json:"catalogue_sha256"`
		SignerKeyID         string `json:"signer_key_id"`
		AcceptedAt          string `json:"accepted_at"`
	}
	if err := json.Unmarshal(stateBytes, &state); err != nil {
		t.Fatalf("state does not parse: %v (%s)", err, stateBytes)
	}
	if state.LastAcceptedVersion != 2 || state.CatalogueSHA256 != wantSHA || state.SignerKeyID != keyIDOf(e.catKey) {
		t.Errorf("state = %+v, want v2 sha %s signer %s", state, wantSHA, keyIDOf(e.catKey))
	}
	snap := e.syncer.Current()
	if snap == nil || snap.Version != 2 || snap.PayloadSHA256 != wantSHA || snap.SignerKeyID != keyIDOf(e.catKey) {
		t.Fatalf("snapshot = %+v, want v2 with sha/signer", snap)
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("heartbeat CatalogueVersion = %d, want 2", got)
	}
	if events := readAuditEvents(t, e.auditPath()); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 on success", len(events))
	}
	st := e.syncer.Status()
	if st.LastSyncResult != "accepted" || st.CatalogueVersion != 2 || st.CatalogueSHA256 != wantSHA ||
		st.SignerKeyID != keyIDOf(e.catKey) || st.ConsecutiveSyncFailures != 0 ||
		st.LastSyncAttemptAt.IsZero() || st.LastSyncSuccessAt.IsZero() {
		t.Errorf("status = %+v, want accepted v2 fields set", st)
	}
	assertNoTempFiles(t, e.stateDir)
	if !strings.Contains(e.stderr.String(), "catalogue accepted (version 2)") {
		t.Errorf("stderr lacks first-acceptance line: %q", e.stderr.String())
	}

	// A newer version swaps and logs the change.
	envV3 := e.envelopeV(t, 3)
	e.fx.serveEnvelope(envV3)
	if out := e.syncer.attempt(context.Background()); out.kind != kindAccepted {
		t.Fatalf("v3 kind = %v, want accepted", out.kind)
	}
	if got := e.syncer.CatalogueVersion(); got != 3 {
		t.Errorf("CatalogueVersion after v3 = %d, want 3", got)
	}
	if !strings.Contains(e.stderr.String(), "catalogue changed (version 2 -> 3)") {
		t.Errorf("stderr lacks version-change line: %q", e.stderr.String())
	}
}

// TestIfNoneMatchGoldenAndFirstSyncOmitted pins the conditional
// request: omitted on first sync, exactly the quoted payload hash
// from local state afterwards, server ETag ignored, 304 keeps
// last-good with no audit entry.
func TestIfNoneMatchGoldenAndFirstSyncOmitted(t *testing.T) {
	e := newEnv(t)
	payload := payloadBytes(2, systemInfoCommands())
	wantSHA := payloadSHA256Hex(payload)
	envV2 := e.envelopeV(t, 2)
	e.fx.setHeader("ETag", `"bogus-server-supplied-etag"`)
	e.fx.serveEnvelope(envV2)
	if out := e.syncer.attempt(context.Background()); out.kind != kindAccepted {
		t.Fatalf("first attempt kind = %v, want accepted", out.kind)
	}
	if got := e.fx.lastCatalogueHeader("If-None-Match"); got != "" {
		t.Errorf("first sync If-None-Match = %q, want omitted", got)
	}
	// The fetch carried no token/secret-style extras beyond the
	// transport's closed header set plus the pinned conditional.
	if got := e.fx.lastCatalogueHeader("Accept"); got != "application/json" {
		t.Errorf("Accept = %q, want application/json", got)
	}
	if got := e.fx.lastCatalogueHeader("Authorization"); got != "" {
		t.Errorf("Authorization = %q, want absent", got)
	}

	// Conditional exchange: a conforming server answers 304 to our
	// exact validator, with its own unrelated ETag we must ignore.
	e.fx.serveStatus(http.StatusNotModified, nil)
	e.fx.setHeader("ETag", `"another-bogus-etag"`)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindNotModified {
		t.Fatalf("304 attempt kind = %v, want not_modified", out.kind)
	}
	wantHeader := `"` + wantSHA + `"`
	if got := e.fx.lastCatalogueHeader("If-None-Match"); got != wantHeader {
		t.Errorf("If-None-Match = %q, want exactly %q (quoted local state sha)", got, wantHeader)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV2) {
		t.Errorf("304 changed catalogue.json")
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("version after 304 = %d, want 2", got)
	}
	if events := readAuditEvents(t, e.auditPath()); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 for accepted+304", len(events))
	}
	if st := e.syncer.Status(); st.LastSyncResult != "not_modified" || st.ConsecutiveSyncFailures != 0 {
		t.Errorf("status after 304 = %+v, want not_modified failures 0", st)
	}
	// Second conditional still uses local state, never the
	// server-supplied ETag.
	_ = e.syncer.attempt(context.Background())
	if got := e.fx.lastCatalogueHeader("If-None-Match"); got != wantHeader {
		t.Errorf("second If-None-Match = %q, want %q (server ETag ignored)", got, wantHeader)
	}
}

// TestNegativeTable is the mandatory negative table: each scenario
// asserts outcome/reason, audit count and fields, catalogue.json
// bytes, state bytes and snapshot version afterwards, starting
// from an accepted v2 last-good.
func TestNegativeTable(t *testing.T) {
	catKeyID := keyIDOf(catalogueTestKey())

	buildScriptPayload := func() []byte {
		return []byte(`{"format_version":1,"version":3,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"script":"evil","parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`)
	}
	tampered := func(t *testing.T, e *env) []byte {
		env3 := e.envelopeV(t, 3)
		var m map[string]any
		if err := json.Unmarshal(env3, &m); err != nil {
			t.Fatal(err)
		}
		alt := payloadBytes(3, systemInfoCommands())
		alt = bytes.Replace(alt, []byte(testIssuedAt), []byte("2026-01-02T00:00:00Z"), 1)
		m["payload"] = base64.StdEncoding.EncodeToString(alt)
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	cases := []struct {
		name        string
		setup       func(t *testing.T, e *env)
		wantKind    attemptKind
		wantCode    string
		wantVersion uint64
		wantSigner  string
		wantAudit   int
		wantRetry   time.Duration
		deleteTrust func(e *env)
		// corruptStateMarker: setup overwrote the state file, so
		// the expected state afterwards is the corrupted bytes.
		corruptStateMarker bool
	}{
		{
			name: "tampered payload",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(tampered(t, e))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueSignatureInvalid, wantAudit: 1,
		},
		{
			name: "signed by unknown key",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(signEnvelope(t, unknownTestKey(), payloadBytes(3, systemInfoCommands())))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueUnknownKey, wantAudit: 1,
		},
		{
			name: "signed by job-signing key",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(signEnvelope(t, jobSigningTestKey(), payloadBytes(3, systemInfoCommands())))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueUnknownKey, wantAudit: 1,
		},
		{
			name: "signed by server CA key",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(signEnvelope(t, e.ca.key, payloadBytes(3, systemInfoCommands())))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueUnknownKey, wantAudit: 1,
		},
		{
			name: "correctly signed script field",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(signEnvelope(t, e.catKey, buildScriptPayload()))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueInvalid, wantAudit: 1,
		},
		{
			name: "correctly signed downgrade",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 1))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueRollback,
			wantVersion: 1, wantSigner: catKeyID, wantAudit: 1,
		},
		{
			name: "equal version different hash",
			setup: func(t *testing.T, e *env) {
				alt := bytes.Replace(payloadBytes(2, systemInfoCommands()), []byte(testIssuedAt), []byte("2026-01-03T00:00:00Z"), 1)
				e.fx.serveEnvelope(signEnvelope(t, e.catKey, alt))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueRollback,
			wantVersion: 2, wantSigner: catKeyID, wantAudit: 1,
		},
		{
			name: "wrong content type",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 3))
				e.fx.setContentType("text/plain")
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueInvalid, wantAudit: 1,
		},
		{
			name: "non-envelope body carrying key material",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusOK, []byte(
					`{"keyid":"`+strings.Repeat("a", 64)+`","public_key":"AAAA","signatures":[]}`))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueInvalid, wantAudit: 1,
		},
		{
			name: "404 transport",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusNotFound, []byte(`{"error":"nope"}`))
			},
			wantKind: kindTransport,
		},
		{
			name: "500 transport",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusInternalServerError, []byte(`{"error":"boom"}`))
			},
			wantKind: kindTransport,
		},
		{
			name: "401 transport",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusUnauthorized, nil)
			},
			wantKind: kindTransport,
		},
		{
			name: "403 transport",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusForbidden, nil)
			},
			wantKind: kindTransport,
		},
		{
			name: "429 transport retry-after clamped",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusTooManyRequests, nil)
				e.fx.setHeader("Retry-After", "10")
			},
			wantKind: kindTransport, wantRetry: 30 * time.Second,
		},
		{
			name: "redirect transport never followed",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusFound, nil)
				e.fx.setHeader("Location", "/v1/catalogue")
			},
			wantKind: kindTransport,
		},
		{
			name: "other 4xx protocol violation",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusBadRequest, []byte(`{"error":"bad"}`))
			},
			wantKind: kindProtocol,
		},
		{
			name: "304 with body protocol violation",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusNotModified, []byte(`{"surprise":true}`))
				e.fx.setRaw304Body(true)
			},
			wantKind: kindProtocol,
		},
		{
			name: "oversized body transport unparsed",
			setup: func(t *testing.T, e *env) {
				e.fx.serveStatus(http.StatusOK, bytes.Repeat([]byte("a"), (1<<20)+1))
			},
			wantKind: kindTransport,
		},
		{
			name: "truncated body transport",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 3))
				e.fx.setTruncate(true)
			},
			wantKind: kindTransport,
		},
		{
			name: "trust directory missing",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 3))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueUnknownKey, wantAudit: 1,
			deleteTrust: func(e *env) { _ = os.RemoveAll(e.trustDir) },
		},
		{
			name: "trust directory empty",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 3))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueUnknownKey, wantAudit: 1,
			deleteTrust: func(e *env) {
				entries, _ := os.ReadDir(e.trustDir)
				for _, en := range entries {
					_ = os.Remove(filepath.Join(e.trustDir, en.Name()))
				}
			},
		},
		{
			name: "malformed trust entry",
			setup: func(t *testing.T, e *env) {
				e.fx.serveEnvelope(e.envelopeV(t, 3))
			},
			wantKind: kindRejected, wantCode: rejection.CodeTrustStoreInvalid, wantAudit: 1,
			deleteTrust: func(e *env) {
				_ = os.WriteFile(filepath.Join(e.trustDir, "garbage.pub"), []byte("not-base64!!"), 0o600)
			},
		},
		{
			name: "corrupt anti-rollback state",
			setup: func(t *testing.T, e *env) {
				if err := os.WriteFile(e.statePath(), []byte("garbage-state"), 0o600); err != nil {
					t.Fatal(err)
				}
				e.fx.serveEnvelope(e.envelopeV(t, 3))
			},
			wantKind: kindRejected, wantCode: rejection.CodeCatalogueStateInvalid, wantAudit: 1,
			// State bytes after must equal the corrupted bytes;
			// asserted via the pre-attempt snapshot taken in the
			// runner below (fileChangedToCorrupt).
			corruptStateMarker: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			envV2 := e.acceptV2(t)
			goodFile := readFileOpt(e.cataloguePath())
			if !bytes.Equal(goodFile, envV2) {
				t.Fatalf("setup file mismatch")
			}
			goodState := readFileOpt(e.statePath())
			before := len(readAuditEvents(t, e.auditPath()))

			tc.setup(t, e)
			if tc.deleteTrust != nil {
				tc.deleteTrust(e)
			}
			wantFile := goodFile
			wantState := goodState
			if tc.corruptStateMarker {
				wantState = []byte("garbage-state")
			}
			_, catReqsBefore := e.fx.counts()
			out := e.syncer.attempt(context.Background())
			_, catReqsAfter := e.fx.counts()

			if out.kind != tc.wantKind {
				t.Fatalf("kind = %d code %q, want kind %d code %q", out.kind, out.reasonCode, tc.wantKind, tc.wantCode)
			}
			if tc.wantCode != "" && out.reasonCode != tc.wantCode {
				t.Errorf("reason = %q, want %q", out.reasonCode, tc.wantCode)
			}
			if tc.wantRetry != 0 && out.retryAfter != tc.wantRetry {
				t.Errorf("retryAfter = %v, want clamped %v", out.retryAfter, tc.wantRetry)
			}
			events := readAuditEvents(t, e.auditPath())
			if delta := len(events) - before; delta != tc.wantAudit {
				t.Fatalf("audit entries added = %d, want %d (all: %+v)", delta, tc.wantAudit, events)
			}
			if tc.wantAudit == 1 {
				assertAuditShape(t, events[len(events)-1], tc.wantCode, tc.wantVersion, tc.wantSigner)
			}
			if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, wantFile) {
				t.Errorf("catalogue.json changed: got %q…, want last-good byte-identical", got[:min(40, len(got))])
			}
			if got := readFileOpt(e.statePath()); !bytes.Equal(got, wantState) {
				t.Errorf("state changed: got %q, want %q", got, wantState)
			}
			if got := e.syncer.CatalogueVersion(); got != 2 {
				t.Errorf("snapshot version = %d, want 2 (last-good kept)", got)
			}
			assertNoTempFiles(t, e.stateDir)
			_ = catReqsBefore
			_ = catReqsAfter
		})
	}
}

// TestEqualVersionSameHashRepairsMissingFile: accepted idempotently,
// state not rewritten (accepted_at stands), missing file repaired.
func TestEqualVersionSameHashRepairsMissingFile(t *testing.T) {
	e := newEnv(t)
	envV2 := e.acceptV2(t)
	stateBefore := readFileOpt(e.statePath())
	if err := os.Remove(e.cataloguePath()); err != nil {
		t.Fatal(err)
	}
	e.fx.serveEnvelope(envV2)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("repair attempt kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV2) {
		t.Errorf("repaired catalogue.json bytes differ")
	}
	if got := readFileOpt(e.statePath()); !bytes.Equal(got, stateBefore) {
		t.Errorf("state rewritten on idempotent repair:\ngot  %s\nwant %s", got, stateBefore)
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("version = %d, want 2", got)
	}
}

// TestKillSwitchEmptyCommandsAccepted: a validly signed newer
// catalogue with an empty commands list is accepted, installed and
// swapped like any other.
func TestKillSwitchEmptyCommandsAccepted(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	envKill := signEnvelope(t, e.catKey, payloadBytes(3, "[]"))
	e.fx.serveEnvelope(envKill)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("kill-switch kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envKill) {
		t.Errorf("kill-switch envelope not installed byte-for-byte")
	}
	snap := e.syncer.Current()
	if snap == nil || snap.Version != 3 || len(snap.Catalogue.Commands) != 0 {
		t.Fatalf("snapshot = %+v, want v3 with zero commands", snap)
	}
}

// TestKeyRemovalTakesEffectWithoutRestart: trust is reloaded every
// attempt; removing a key file makes the next sync reject its
// catalogues, and a remaining trusted key still works.
func TestKeyRemovalTakesEffectWithoutRestart(t *testing.T) {
	e := newEnv(t)
	writeTrustKey(t, e.trustDir, pubOf(e.secondKey))
	e.acceptV2(t)

	// Remove the catalogue key; its v3 is now unknown-key.
	if err := os.Remove(filepath.Join(e.trustDir, keyIDOf(e.catKey)+".pub")); err != nil {
		t.Fatal(err)
	}
	e.fx.serveEnvelope(e.envelopeV(t, 3))
	out := e.syncer.attempt(context.Background())
	if out.kind != kindRejected || out.reasonCode != rejection.CodeCatalogueUnknownKey {
		t.Fatalf("after removal kind/code = %v/%q, want rejected catalogue_unknown_key", out.kind, out.reasonCode)
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("version = %d, want 2 kept", got)
	}

	// The second key (still trusted) signs the same v3 payload.
	envV3Second := signEnvelope(t, e.secondKey, payloadBytes(3, systemInfoCommands()))
	e.fx.serveEnvelope(envV3Second)
	out = e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("second-key attempt kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if snap := e.syncer.Current(); snap == nil || snap.SignerKeyID != keyIDOf(e.secondKey) {
		t.Errorf("snapshot signer = %+v, want second key", snap)
	}
}

// TestAuditUnavailableAtRejection: nothing installed or swapped,
// audit_unavailable on stderr, retry succeeds after repair.
func TestAuditUnavailableAtRejection(t *testing.T) {
	e := newEnv(t)
	envV2 := e.acceptV2(t)
	goodState := readFileOpt(e.statePath())
	e.auditSwitch.setFail(true)
	// A correctly signed downgrade is a rejection needing audit.
	e.fx.serveEnvelope(e.envelopeV(t, 1))
	out := e.syncer.attempt(context.Background())
	if out.kind != kindRejected || out.reasonCode != rejection.CodeCatalogueRollback {
		t.Fatalf("kind/code = %v/%q, want rejected catalogue_rollback", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV2) {
		t.Errorf("catalogue.json changed while audit unavailable")
	}
	if got := readFileOpt(e.statePath()); !bytes.Equal(got, goodState) {
		t.Errorf("state changed while audit unavailable")
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("snapshot swapped while audit unavailable (version %d)", got)
	}
	if !strings.Contains(e.stderr.String(), "audit_unavailable") {
		t.Errorf("stderr lacks audit_unavailable: %q", e.stderr.String())
	}
	if events := readAuditEvents(t, e.auditPath()); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 (writer failing)", len(events))
	}

	// Repair and retry: the same rejection is now audited once.
	e.auditSwitch.setFail(false)
	out = e.syncer.attempt(context.Background())
	if out.kind != kindRejected {
		t.Fatalf("retry kind = %v, want rejected", out.kind)
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events) != 1 {
		t.Fatalf("audit events after repair = %d, want 1", len(events))
	}
	assertAuditShape(t, events[0], rejection.CodeCatalogueRollback, 1, keyIDOf(e.catKey))
}

// TestInstallFailureAfterStatePersisted: rename failure after
// acceptance audits catalogue_state_invalid, keeps the old
// snapshot, never rewrites state backwards, and the next sync
// repairs via idempotent re-acceptance.
func TestInstallFailureAfterStatePersisted(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	envV3 := e.envelopeV(t, 3)
	// Block the install target with a directory at catalogue.json.
	if err := os.Remove(e.cataloguePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.cataloguePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	e.fx.serveEnvelope(envV3)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindRejected || out.reasonCode != rejection.CodeCatalogueStateInvalid {
		t.Fatalf("kind/code = %v/%q, want rejected catalogue_state_invalid", out.kind, out.reasonCode)
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("snapshot version = %d, want old 2 kept", got)
	}
	stateAfterFailure := readFileOpt(e.statePath())
	wantSHA := payloadSHA256Hex(payloadBytes(3, systemInfoCommands()))
	if !strings.Contains(string(stateAfterFailure), `"last_accepted_version":3`) ||
		!strings.Contains(string(stateAfterFailure), wantSHA) {
		t.Fatalf("state did not advance to v3 despite install failure: %s", stateAfterFailure)
	}
	events := readAuditEvents(t, e.auditPath())
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	assertAuditShape(t, events[0], rejection.CodeCatalogueStateInvalid, 3, keyIDOf(e.catKey))
	assertNoTempFiles(t, e.stateDir)

	// Unblock and retry: idempotent repair, state bytes unchanged.
	if err := os.Remove(e.cataloguePath()); err != nil {
		t.Fatal(err)
	}
	out = e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("repair kind = %v code %q, want accepted", out.kind, out.reasonCode)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV3) {
		t.Errorf("repaired file differs")
	}
	if got := readFileOpt(e.statePath()); !bytes.Equal(got, stateAfterFailure) {
		t.Errorf("state rewritten on idempotent repair")
	}
	if got := e.syncer.CatalogueVersion(); got != 3 {
		t.Errorf("snapshot version = %d, want 3 after repair", got)
	}
}

// TestSnapshotImmutabilityAndSwap: a snapshot captured before a
// swap remains the old version for its holder while new readers
// see the new one; published snapshots are never mutated.
func TestSnapshotImmutabilityAndSwap(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	snap1 := e.syncer.Current()
	if snap1 == nil {
		t.Fatal("no snapshot after accept")
	}
	before, err := json.Marshal(snap1.Catalogue)
	if err != nil {
		t.Fatal(err)
	}
	e.fx.serveEnvelope(e.envelopeV(t, 3))
	if out := e.syncer.attempt(context.Background()); out.kind != kindAccepted {
		t.Fatalf("v3 attempt kind = %v", out.kind)
	}
	snap2 := e.syncer.Current()
	if snap1.Version != 2 || snap2.Version != 3 {
		t.Errorf("versions = %d (captured) / %d (current), want 2/3", snap1.Version, snap2.Version)
	}
	after, err := json.Marshal(snap1.Catalogue)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("captured snapshot mutated by swap")
	}
	if snap1 == snap2 {
		t.Errorf("swap reused the same snapshot pointer")
	}

	// Concurrent readers while swapping (race detector food).
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					s := e.syncer.Current()
					if s != nil {
						_ = s.Version
						_ = s.Catalogue.Commands
					}
					_ = e.syncer.CatalogueVersion()
					_ = e.syncer.Status()
				}
			}
		}()
	}
	for v := 4; v <= 6; v++ {
		e.fx.serveEnvelope(e.envelopeV(t, v))
		if out := e.syncer.attempt(context.Background()); out.kind != kindAccepted {
			t.Fatalf("v%d attempt kind = %v code %q", v, out.kind, out.reasonCode)
		}
	}
	close(stop)
	wg.Wait()
	if got := e.syncer.CatalogueVersion(); got != 6 {
		t.Errorf("final version = %d, want 6", got)
	}
	if snap1.Version != 2 {
		t.Errorf("captured snapshot version now %d, want still 2", snap1.Version)
	}
}

// TestInstallAtomicityReader: a concurrent reader never observes a
// partial catalogue.json during installs.
func TestInstallAtomicityReader(t *testing.T) {
	e := newEnv(t)
	envV2 := e.acceptV2(t)
	served := map[string]bool{string(envV2): true}
	var mu sync.Mutex
	var violations []string
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(e.cataloguePath())
			if err != nil {
				continue
			}
			mu.Lock()
			if !served[string(data)] {
				violations = append(violations, fmt.Sprintf("partial/unknown bytes len=%d", len(data)))
			}
			mu.Unlock()
		}
	}()
	for v := 3; v <= 7; v++ {
		envV := e.envelopeV(t, v)
		mu.Lock()
		served[string(envV)] = true
		mu.Unlock()
		e.fx.serveEnvelope(envV)
		// On Windows the rename over catalogue.json fails with
		// access denied while the reader goroutine holds the file
		// open (MoveFileEx cannot replace an open destination).
		// The attempt then fails closed as
		// catalogue_state_invalid after persisting state, exactly
		// the pinned install-failure path, and the next attempt
		// repairs idempotently once the reader's handle closes.
		// Retry only that code; the no-partial-read assertion
		// below is unaffected and remains strict on both OSes.
		accepted := false
		for try := 0; try < 200 && !accepted; try++ {
			out := e.syncer.attempt(context.Background())
			switch {
			case out.kind == kindAccepted:
				accepted = true
			case out.kind == kindRejected && out.reasonCode == rejection.CodeCatalogueStateInvalid:
				time.Sleep(2 * time.Millisecond)
			default:
				t.Fatalf("v%d attempt kind = %v code %q, want accepted (or transient catalogue_state_invalid under reader contention)", v, out.kind, out.reasonCode)
			}
		}
		if !accepted {
			t.Fatalf("v%d never accepted under reader contention", v)
		}
	}
	close(stop)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(violations) != 0 {
		t.Errorf("reader observed non-atomic installs: %v", violations[:min(3, len(violations))])
	}
}

// TestHolderZeroValue: a fresh holder reports nil/0 and implements
// the heartbeat provider half truthfully.
func TestHolderZeroValue(t *testing.T) {
	h := NewHolder()
	if h.Current() != nil || h.CatalogueVersion() != 0 {
		t.Errorf("fresh holder = %v/%d, want nil/0", h.Current(), h.CatalogueVersion())
	}
	if c, r, f := h.JobCounters(); c != 0 || r != 0 || f != 0 {
		t.Errorf("counters = %d/%d/%d, want zeroes", c, r, f)
	}
	var nilHolder *Holder
	if nilHolder.Current() != nil || nilHolder.CatalogueVersion() != 0 {
		t.Errorf("nil holder must report nil/0, never panic")
	}
}

// Test304ChunkedBodyResidual pins the documented residual: a
// chunked 304 body carries no Content-Length, and Go's HTTP
// transport discards 304 wire bytes before the caller can see
// them, so the attempt surfaces as an empty-body 304. The body is
// inert either way — never parsed, verified or installed — and
// last-good is kept with no audit entry. The declared-length form
// IS classified a protocol violation (negative table).
func Test304ChunkedBodyResidual(t *testing.T) {
	e := newEnv(t)
	envV2 := e.acceptV2(t)
	e.fx.serveStatus(http.StatusNotModified, []byte(`{"surprise":true}`))
	e.fx.setRaw304Chunked(true)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindNotModified && out.kind != kindTransport && out.kind != kindProtocol {
		t.Fatalf("chunked-304 kind = %v, want an inert non-accept outcome", out.kind)
	}
	if got := readFileOpt(e.cataloguePath()); !bytes.Equal(got, envV2) {
		t.Errorf("chunked 304 body reached catalogue.json")
	}
	if got := e.syncer.CatalogueVersion(); got != 2 {
		t.Errorf("version = %d, want 2 kept", got)
	}
	if events := readAuditEvents(t, e.auditPath()); len(events) != 0 {
		t.Errorf("audit events = %d, want 0", len(events))
	}
	t.Logf("observed chunked-304 outcome kind = %d (stdlib discards the body)", out.kind)
}

func TestDeclaredContentLength(t *testing.T) {
	cases := []struct {
		header string
		want   int64
	}{
		{"", 0}, {"0", 0}, {"17", 17}, {"1048576", 1048576},
		{"abc", 0}, {"-5", 0}, {"1.5", 0}, {" 12", 0},
	}
	for _, tc := range cases {
		h := http.Header{}
		if tc.header != "" {
			h.Set("Content-Length", tc.header)
		}
		if got := declaredContentLength(h); got != tc.want {
			t.Errorf("declaredContentLength(%q) = %d, want %d", tc.header, got, tc.want)
		}
	}
}
