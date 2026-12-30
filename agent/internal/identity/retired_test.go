package identity

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

// Amendment A: retired public-only records persist before
// private-key destruction, load back through the history
// keyring, tolerate the strict identity scan, and contain no
// private material.
func TestRetiredPublicKeyRecords(t *testing.T) {
	dir := t.TempDir()
	id, _, err := Ensure(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordRetiredPublicKey(dir, id.PublicKey); err != nil {
		t.Fatalf("RecordRetiredPublicKey: %v", err)
	}
	// Idempotent second record.
	if err := RecordRetiredPublicKey(dir, id.PublicKey); err != nil {
		t.Fatalf("RecordRetiredPublicKey again: %v", err)
	}
	recordPath := filepath.Join(RetiredDir(dir), id.Fingerprint+".pub")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := ParsePublicKey(data)
	if !ok || string(pub) != string(id.PublicKey) {
		t.Fatalf("record does not parse to the public key: %q", data)
	}
	if len(data) != 45 || data[44] != '\n' {
		t.Errorf("record form = %d bytes, want 45 (44 b64 + LF)", len(data))
	}
	// Scan tolerance: the identity still loads with the
	// retired directory present.
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with retired dir: %v", err)
	}
	if loaded.Fingerprint != id.Fingerprint {
		t.Errorf("loaded fingerprint changed")
	}
	history := PublicKeyHistory(dir)
	got, ok := history[id.Fingerprint]
	if !ok || string(got) != string(id.PublicKey) {
		t.Errorf("history missing current key: %v", history)
	}
	retired := RetiredPublicKeys(dir)
	if len(retired) != 1 {
		t.Errorf("retired records = %d, want 1", len(retired))
	}
	// A malformed record is skipped, never trusted.
	badPath := filepath.Join(RetiredDir(dir), "badbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbad01.pub")
	if err := os.WriteFile(badPath, []byte("not canonical"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := RetiredPublicKeys(dir); len(got) != 1 {
		t.Errorf("retired records after malformed = %d, want 1", len(got))
	}
	// Non-canonical forms rejected by the parser.
	for _, form := range []string{
		"QUJD",              // short, unpadded-looking
		string(data[:44]),   // missing LF
		string(data) + "\n", // double LF
	} {
		if _, ok := ParsePublicKey([]byte(form)); ok {
			t.Errorf("ParsePublicKey accepted non-canonical %q", form)
		}
	}
	_ = ed25519.PublicKey{}
}

// A retired record outlives destruction of the private key:
// after the generation's private material is gone, the
// history keyring still carries its public key.
func TestRetiredRecordSurvivesPrivateDeletion(t *testing.T) {
	dir := t.TempDir()
	id, _, err := Ensure(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordRetiredPublicKey(dir, id.PublicKey); err != nil {
		t.Fatal(err)
	}
	// Destroy the private identity material (renewal-style).
	if err := os.Remove(filepath.Join(Dir(dir), "identity.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(Dir(dir), "machine-id")); err != nil {
		t.Fatal(err)
	}
	history := PublicKeyHistory(dir)
	got, ok := history[id.Fingerprint]
	if !ok || string(got) != string(id.PublicKey) {
		t.Fatalf("history after private destruction = %v, want retired pub present", history)
	}
}
