package operatorauth

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func windowRecord(t *testing.T, extra map[string]any) string {
	t.Helper()
	op := operatorTestKey()
	rec := map[string]any{
		"role":           "operator",
		"key_id":         keyIDOf(op),
		"public_key":     base64.StdEncoding.EncodeToString(pubOf(op)),
		"provisioned_at": "2026-12-01T00:00:00Z",
		"revoked":        false,
	}
	for k, v := range extra {
		rec[k] = v
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAnchorWindowFieldsLoad(t *testing.T) {
	path := writeAnchorStore(t, windowRecord(t, map[string]any{
		"not_before":   "2026-12-01T00:00:00Z",
		"not_after":    "2027-12-01T00:00:00Z",
		"status":       "retiring",
		"retire_after": "2027-01-15T00:00:00Z",
	}))
	store, err := LoadAnchors(path)
	if err != nil {
		t.Fatal(err)
	}
	anchors := store.Anchors()
	if len(anchors) != 1 || !anchors[0].Retiring() {
		t.Fatalf("anchors = %+v", anchors)
	}
	// Inside the window and before retire_after: valid.
	if !anchors[0].ValidAt(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("anchor should be valid inside window")
	}
	// At retire_after: retiring authority has ended.
	if anchors[0].ValidAt(time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("anchor valid at retire_after")
	}
	// Legacy record without window fields still loads with
	// merged semantics (existing tests) and never expires.
	legacy := writeAnchorStore(t, anchorRecordJSON(t, "op", pubOf(operatorTestKey()), keyIDOf(operatorTestKey()), false))
	lstore, err := LoadAnchors(legacy)
	if err != nil {
		t.Fatal(err)
	}
	la := lstore.Anchors()
	if len(la) != 1 || !la[0].ValidAt(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("legacy anchor = %+v", la)
	}
}

func TestAnchorWindowInvalidCombos(t *testing.T) {
	cases := map[string]map[string]any{
		"retiring without retire_after": {"status": "retiring"},
		"active with retire_after":      {"status": "active", "retire_after": "2027-01-15T00:00:00Z"},
		"retire_after without status":   {"retire_after": "2027-01-15T00:00:00Z"},
		"bogus status":                  {"status": "pending"},
		"window reversed":               {"not_before": "2027-01-01T00:00:00Z", "not_after": "2026-01-01T00:00:00Z"},
		"window offset timezone":        {"not_before": "2026-12-01T00:00:00+01:00"},
	}
	for name, extra := range cases {
		path := writeAnchorStore(t, windowRecord(t, extra))
		store, err := LoadAnchors(path)
		if err == nil {
			t.Fatalf("%s: loaded without error", name)
		}
		if rejection.CodeOf(err) != rejection.CodeTrustStoreInvalid {
			t.Fatalf("%s: code = %s, want trust_store_invalid", name, rejection.CodeOf(err))
		}
		if !store.Invalid() {
			t.Fatalf("%s: store not flagged invalid", name)
		}
	}
}

func TestVerifyRetiringAnchorAfterRetireAfter(t *testing.T) {
	op := operatorTestKey()
	// testNow is the fixture instant; retire_after is one
	// hour before it, so the retiring authority has ended.
	retireAfter := testNow.Add(-time.Hour).UTC().Format(time.RFC3339)
	store := NewAnchorStore([]Anchor{{
		Role:            RoleOperator,
		KeyID:           keyIDOf(op),
		PublicKey:       pubOf(op),
		Status:          "retiring",
		RetireAfterText: retireAfter,
	}})
	raw := validEnvelope(t)
	_, failure := Verify(raw, store, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationUnknownKey)
	// The helper enforces the identical rule independently.
	_, failure = VerifyHelper(raw, store, HelperBinding{
		MachineID:        testBinding().MachineID,
		JobID:            testBinding().JobID,
		CommandID:        testBinding().CommandID,
		ParametersSHA256: testBinding().ParametersSHA256,
		CatalogueVersion: testBinding().CatalogueVersion,
	}, testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationUnknownKey)
	// Before retire_after (a store whose retire_after is
	// still ahead of the fixture instant) the same envelope
	// verifies.
	freshStore := NewAnchorStore([]Anchor{{
		Role:            RoleOperator,
		KeyID:           keyIDOf(op),
		PublicKey:       pubOf(op),
		Status:          "retiring",
		RetireAfterText: testNow.Add(time.Hour).UTC().Format(time.RFC3339),
	}})
	if _, failure := Verify(raw, freshStore, testBinding(), testNow); failure != nil {
		t.Fatalf("before retire_after failed: %+v", failure)
	}
}

func TestVerifyAnchorPastNotAfter(t *testing.T) {
	op := operatorTestKey()
	store := NewAnchorStore([]Anchor{{
		Role:          RoleOperator,
		KeyID:         keyIDOf(op),
		PublicKey:     pubOf(op),
		NotBeforeText: testNow.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
		NotAfterText:  testNow.Add(-time.Hour).UTC().Format(time.RFC3339),
	}})
	_, failure := Verify(validEnvelope(t), store, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationUnknownKey)
}

func TestLoadAnchorsForRoleUpdate(t *testing.T) {
	op := operatorTestKey()
	rec := map[string]any{
		"role":           "update",
		"key_id":         keyIDOf(op),
		"public_key":     base64.StdEncoding.EncodeToString(pubOf(op)),
		"provisioned_at": "2026-12-01T00:00:00Z",
		"revoked":        false,
	}
	raw, _ := json.Marshal(rec)
	path := filepath.Join(t.TempDir(), "update-trust.json")
	if err := os.WriteFile(path, []byte(`{"anchors":[`+string(raw)+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadAnchorsForRole(path, RoleUpdate)
	if err != nil {
		t.Fatal(err)
	}
	if store.NonRevokedCount() != 1 {
		t.Fatalf("update anchors = %d, want 1", store.NonRevokedCount())
	}
	// The same file is not a valid operator store.
	if _, err := LoadAnchors(path); err == nil {
		t.Fatal("update record loaded as operator anchor")
	}
	// Absent update file: empty store, no error (no anchor).
	absent, err := LoadAnchorsForRole(filepath.Join(t.TempDir(), "update-trust.json"), RoleUpdate)
	if err != nil || absent.NonRevokedCount() != 0 {
		t.Fatalf("absent update store = %+v err %v", absent, err)
	}
}
