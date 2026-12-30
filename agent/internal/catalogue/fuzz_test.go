package catalogue

import (
	"crypto/ed25519"
	"testing"
)

// FuzzCatalogueEnvelopeDecode exercises the real catalogue decoders:
// the DSSE envelope shell, the payload decoder and the full Verify
// path against a one-key test trust store. Seeds are committed in
// testdata/fuzz/FuzzCatalogueEnvelopeDecode and replayed as ordinary
// tests; the corpus holds a correctly signed envelope, an empty
// object and truncated forms.
func FuzzCatalogueEnvelopeDecode(f *testing.F) {
	f.Add(signedEnvelope([]byte(pinnedPayloadV2)))
	f.Add([]byte("{}"))
	f.Add([]byte(""))
	f.Add([]byte(`{"payloadType":"application/vnd.sealrun.catalogue.v1+json"}`))
	trust := NewTrustStoreFromKeys([]ed25519.PublicKey{publicKey(catalogueTestKey())})
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := decodeEnvelope(data)
		if err == nil && env != nil {
			_, _ = decodePayload(env.payload, env.keyID)
		}
		_, _ = Verify(data, trust)
	})
}
