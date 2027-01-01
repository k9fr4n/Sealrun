package updateverify_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

// seedSigner is a fixed test key (seed corpus only, never a
// production key) so fuzz inputs survive signature lookup long
// enough to exercise payload decoding.
var seedSigner = ed25519.NewKeyFromSeed([]byte("01234567890123456789012345678901"))

func seedLookup(keyID string) (ed25519.PublicKey, updateverify.AnchorState) {
	pub := seedSigner.Public().(ed25519.PublicKey)
	if keyID == updateverify.RawKeyID(pub) {
		return pub, updateverify.AnchorUsable
	}
	return nil, updateverify.AnchorUnknown
}

func FuzzDecodePayload(f *testing.F) {
	s := testSigner{pub: seedSigner.Public().(ed25519.PublicKey), priv: seedSigner}
	f.Add(s.envelope(updateverify.PayloadType, validPayload()))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add(validPayload())
	f.Add([]byte(`{"protocol_version":"1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = updateverify.DecodePayload(data)
		_, _ = updateverify.Verify(data, seedLookup, freshQuery, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
		_ = updateverify.ValidArtefactURL(string(data))
		_ = updateverify.ValidBaseURL(string(data))
	})
}
