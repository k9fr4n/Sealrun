package catalogue

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestKeyID(t *testing.T) {
	pub := publicKey(catalogueTestKey())
	if got, want := KeyID(pub), "31f018a19c9a71e8cd8489d18f461c321aad72592615854805cd00f231b9fee9"; got != want {
		t.Errorf("KeyID = %q, want %q", got, want)
	}
	if got := KeyID(nil); got != "" {
		t.Errorf("KeyID(nil) = %q, want empty", got)
	}
	if got := KeyID(ed25519.PublicKey(make([]byte, 31))); got != "" {
		t.Errorf("KeyID(31 bytes) = %q, want empty", got)
	}
	if got := KeyID(ed25519.PublicKey(make([]byte, 33))); got != "" {
		t.Errorf("KeyID(33 bytes) = %q, want empty", got)
	}
}

func TestLoadTrustStoreValid(t *testing.T) {
	pub1 := publicKey(catalogueTestKey())
	pub2 := publicKey(unknownTestKey())
	store, err := LoadTrustStore(writeTrustDir(t, pub1, pub2))
	if err != nil {
		t.Fatalf("LoadTrustStore: %v", err)
	}
	want := []string{KeyID(pub1), KeyID(pub2)}
	sort.Strings(want)
	got := store.KeyIDs()
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("KeyIDs = %v, want sorted %v", got, want)
	}
	// A catalogue signed by the second key verifies against this store.
	cat, err := Verify(signEnvelopeBytes(unknownTestKey(), PayloadType, []byte(pinnedPayloadV2)), store)
	if err != nil {
		t.Fatalf("second-key catalogue rejected: %v", err)
	}
	if cat.SignerKeyID != KeyID(pub2) {
		t.Errorf("signer = %s, want %s", cat.SignerKeyID, KeyID(pub2))
	}
	// Nil store KeyIDs is an empty slice, never a panic.
	var nilStore *TrustStore
	if ids := nilStore.KeyIDs(); len(ids) != 0 {
		t.Errorf("nil KeyIDs = %v, want empty", ids)
	}
}

func TestLoadTrustStoreTrailingNewlines(t *testing.T) {
	pub := publicKey(catalogueTestKey())
	variants := []struct {
		name    string
		content string
	}{
		{"no newline", base64.StdEncoding.EncodeToString(pub)},
		{"LF", base64.StdEncoding.EncodeToString(pub) + "\n"},
		{"CRLF", base64.StdEncoding.EncodeToString(pub) + "\r\n"},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFileBytes(t, filepath.Join(dir, KeyID(pub)+".pub"), []byte(tc.content), 0o644)
			store, err := LoadTrustStore(dir)
			if err != nil {
				t.Fatalf("LoadTrustStore: %v", err)
			}
			if len(store.KeyIDs()) != 1 {
				t.Errorf("KeyIDs = %v", store.KeyIDs())
			}
		})
	}
}

func TestLoadTrustStoreMissingAndEmpty(t *testing.T) {
	// Row 8: missing directory and empty directory -> catalogue_unknown_key.
	_, err := LoadTrustStore(filepath.Join(t.TempDir(), "does-not-exist"))
	if got := rejection.CodeOf(err); got != rejection.CodeCatalogueUnknownKey {
		t.Errorf("missing dir code = %q, want %q (err %v)", got, rejection.CodeCatalogueUnknownKey, err)
	}
	_, err = LoadTrustStore(t.TempDir())
	if got := rejection.CodeOf(err); got != rejection.CodeCatalogueUnknownKey {
		t.Errorf("empty dir code = %q, want %q (err %v)", got, rejection.CodeCatalogueUnknownKey, err)
	}
}

func TestLoadTrustStoreInvalid(t *testing.T) {
	pub := publicKey(catalogueTestKey())
	other := publicKey(unknownTestKey())
	b64 := base64.StdEncoding.EncodeToString(pub)

	write := func(t *testing.T, name, content string) string {
		t.Helper()
		dir := t.TempDir()
		writeFileBytes(t, filepath.Join(dir, name), []byte(content), 0o644)
		return dir
	}

	tests := []struct {
		name string
		dir  func(t *testing.T) string
	}{
		{"empty path", func(t *testing.T) string { return "" }},
		{"fingerprint mismatch", func(t *testing.T) string {
			// File named for pub, content is the other key.
			return write(t, KeyID(pub)+".pub", base64.StdEncoding.EncodeToString(other))
		}},
		{"PEM armour", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", "-----BEGIN PUBLIC KEY-----\n"+b64+"\n-----END PUBLIC KEY-----\n")
		}},
		{"31 byte key", func(t *testing.T) string {
			raw := make([]byte, 31)
			sum := sha256.Sum256(raw)
			return write(t, hex.EncodeToString(sum[:])+".pub", base64.StdEncoding.EncodeToString(raw))
		}},
		{"33 byte key", func(t *testing.T) string {
			raw := make([]byte, 33)
			sum := sha256.Sum256(raw)
			return write(t, hex.EncodeToString(sum[:])+".pub", base64.StdEncoding.EncodeToString(raw))
		}},
		{"stray notes.txt", func(t *testing.T) string {
			dir := writeTrustDir(t, pub)
			writeFileBytes(t, filepath.Join(dir, "notes.txt"), []byte(b64), 0o644)
			return dir
		}},
		{"wrong-case extension", func(t *testing.T) string {
			return write(t, KeyID(pub)+".PUB", b64)
		}},
		{"uppercase keyid file name", func(t *testing.T) string {
			return write(t, strings.ToUpper(KeyID(pub))+".pub", b64)
		}},
		{"subdir in trust dir", func(t *testing.T) string {
			dir := writeTrustDir(t, pub)
			if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"subdir named like a key", func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, KeyID(pub)+".pub"), 0o755); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"missing padding", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", strings.TrimRight(b64, "="))
		}},
		{"extra blank line", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", b64+"\n\n")
		}},
		{"leading whitespace", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", " "+b64+"\n")
		}},
		{"trailing garbage after newline", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", b64+"\nxyz")
		}},
		{"empty file", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", "")
		}},
		{"file over 1KiB", func(t *testing.T) string {
			return write(t, KeyID(pub)+".pub", strings.Repeat("A", 2048))
		}},
		{"trust path is a file", func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "afile")
			writeFileBytes(t, path, []byte("x"), 0o644)
			return path
		}},
		{"65 key files", func(t *testing.T) string {
			dir := t.TempDir()
			for i := 0; i < 65; i++ {
				k := publicKey(testKeyFromLabel(fmt.Sprintf("sealrun-test-only-many-key-%d", i)))
				writeFileBytes(t, filepath.Join(dir, KeyID(k)+".pub"), []byte(base64.StdEncoding.EncodeToString(k)), 0o644)
			}
			return dir
		}},
		{"malformed second file fails whole load", func(t *testing.T) string {
			dir := writeTrustDir(t, pub)
			writeFileBytes(t, filepath.Join(dir, strings.Repeat("a", 64)+".pub"), []byte("not-base64!!!"), 0o644)
			return dir
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadTrustStore(tc.dir(t))
			if got := rejection.CodeOf(err); got != rejection.CodeTrustStoreInvalid {
				t.Errorf("code = %q, want %q (err %v)", got, rejection.CodeTrustStoreInvalid, err)
			}
		})
	}

	t.Run("symlink is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			// Creating symlinks on Windows CI may lack privilege; the
			// Linux leg covers this row and the code path is shared.
			t.Skip("symlink creation requires privilege on Windows")
		}
		dir := t.TempDir()
		target := filepath.Join(dir, "target.pub")
		writeFileBytes(t, target, []byte(b64+"\n"), 0o644)
		link := filepath.Join(t.TempDir(), KeyID(pub)+".pub")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		// The trust dir is link's parent; target.pub as a sibling stray
		// would also fail. Use a clean dir containing only the symlink.
		linkDir := filepath.Dir(link)
		_ = linkDir
		_, err := LoadTrustStore(filepath.Dir(link))
		if got := rejection.CodeOf(err); got != rejection.CodeTrustStoreInvalid {
			t.Errorf("symlink code = %q, want trust_store_invalid (err %v)", got, err)
		}
	})
}
