// Trusted key store: locally configured catalogue public keys.
//
// One key per file in the trust directory, named <keyid>.pub where keyid
// is the lowercase hex SHA-256 fingerprint of the raw 32-byte Ed25519
// public key. File content is canonical standard base64 of the raw key,
// optionally followed by one trailing newline. Loading is fail-closed
// and total: any malformed entry fails the whole load with
// trust_store_invalid; a missing or empty trust directory is
// catalogue_unknown_key (with no trusted key, every catalogue is by
// definition signed by an unknown key).
package catalogue

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	maxTrustKeys     = 64
	maxTrustFileSize = 1 << 10 // 1 KiB
)

// TrustStore is a set of trusted catalogue public keys by keyid.
type TrustStore struct {
	keys map[string]ed25519.PublicKey
}

// KeyID returns the lowercase hex SHA-256 fingerprint of pub, or "" if
// pub is not a 32-byte Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// LoadTrustStore loads every key file in dir, failing closed on any
// malformed entry. A nil or empty store is never returned with a nil
// error: a missing or empty directory is catalogue_unknown_key, a
// malformed directory is trust_store_invalid, and an empty path is
// trust_store_invalid.
func LoadTrustStore(dir string) (*TrustStore, error) {
	if dir == "" {
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "trust directory path is empty")
	}
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, rejection.New(rejection.CodeCatalogueUnknownKey, "trust directory %s does not exist", dir)
		}
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "trust directory %s: %v", dir, err)
	}
	if !info.IsDir() {
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "trust directory %s is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "trust directory %s: %v", dir, err)
	}
	if len(entries) == 0 {
		return nil, rejection.New(rejection.CodeCatalogueUnknownKey, "trust directory %s is empty", dir)
	}
	if len(entries) > maxTrustKeys {
		return nil, rejection.New(rejection.CodeTrustStoreInvalid, "trust directory %s contains more than %d entries", dir, maxTrustKeys)
	}
	store := &TrustStore{keys: make(map[string]ed25519.PublicKey, len(entries))}
	// Sort entry names for deterministic diagnostics.
	names := make([]string, 0, len(entries))
	byName := make(map[string]os.DirEntry, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
		byName[entry.Name()] = entry
	}
	sort.Strings(names)
	for _, name := range names {
		pub, err := loadTrustFile(dir, name, byName[name])
		if err != nil {
			return nil, err
		}
		store.keys[KeyID(pub)] = pub
	}
	return store, nil
}

func loadTrustFile(dir, name string, entry os.DirEntry) (ed25519.PublicKey, error) {
	invalid := func(format string, args ...any) error {
		return rejection.New(rejection.CodeTrustStoreInvalid, "trust file %s: %s", name, fmt.Sprintf(format, args...))
	}
	keyID, ok := strings.CutSuffix(name, ".pub")
	if !ok || !isKeyIDForm(keyID) {
		return nil, invalid("file name is not <keyid>.pub")
	}
	path := filepath.Join(dir, name)
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, invalid("cannot stat file: %v", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		return nil, invalid("file is a symlink")
	}
	if linkInfo.IsDir() {
		return nil, invalid("entry is a directory")
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, invalid("entry is not a regular file")
	}
	if linkInfo.Size() > maxTrustFileSize {
		return nil, invalid("file exceeds %d bytes", maxTrustFileSize)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, invalid("cannot read file: %v", err)
	}
	if len(content) > maxTrustFileSize {
		return nil, invalid("file exceeds %d bytes", maxTrustFileSize)
	}
	// Optionally one trailing newline (\n or \r\n), nothing else.
	// A lone trailing \r or leftover newline/whitespace fails the
	// canonical base64 check below (re-encoding cannot reproduce it),
	// as do PEM armour, comments and BOMs.
	text := string(content)
	if strings.HasSuffix(text, "\r\n") {
		text = text[:len(text)-2]
	} else {
		text = strings.TrimSuffix(text, "\n")
	}
	decoded, err := canonicalBase64(text)
	if err != nil {
		return nil, invalid("content is not canonical base64")
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, invalid("decoded key is %d bytes, want %d", len(decoded), ed25519.PublicKeySize)
	}
	pub := ed25519.PublicKey(decoded)
	if got := KeyID(pub); got != keyID {
		return nil, invalid("file name keyid does not match content fingerprint")
	}
	return pub, nil
}

// KeyIDs returns the sorted keyids in the store, for diagnostics and
// tests. A nil store returns an empty slice.
func (s *TrustStore) KeyIDs() []string {
	if s == nil || len(s.keys) == 0 {
		return []string{}
	}
	ids := make([]string, 0, len(s.keys))
	for id := range s.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// PublicKey returns a copy of the trusted key for keyid
// (issue #44: building rotated effective sets needs the
// provisioned keys). A nil store returns false for every id.
func (s *TrustStore) PublicKey(keyID string) (ed25519.PublicKey, bool) {
	pub, ok := s.lookup(keyID)
	if !ok {
		return nil, false
	}
	return append(ed25519.PublicKey(nil), pub...), true
}

// NewTrustStoreFromKeys builds a store from already-validated
// keys (issue #44 rotated effective sets). Keys that are not
// 32-byte Ed25519 public keys are skipped; keyids are always
// recomputed from the key bytes.
func NewTrustStoreFromKeys(keys []ed25519.PublicKey) *TrustStore {
	store := &TrustStore{keys: make(map[string]ed25519.PublicKey, len(keys))}
	for _, pub := range keys {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		store.keys[KeyID(pub)] = append(ed25519.PublicKey(nil), pub...)
	}
	return store
}

// lookup returns the trusted key for keyid, if present. A nil store
// behaves as an empty store.
func (s *TrustStore) lookup(keyID string) (ed25519.PublicKey, bool) {
	if s == nil {
		return nil, false
	}
	pub, ok := s.keys[keyID]
	return pub, ok
}
