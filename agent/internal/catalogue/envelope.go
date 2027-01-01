// DSSE envelope decoding and Pre-Auth-Encoding (PAE) construction.
//
// The catalogue file is one DSSE envelope: a single JSON object with
// exactly payloadType, payload and signatures (exactly one signature).
// The signature is Ed25519 over the PAE of the exact decoded payload
// bytes. There is no algorithm negotiation: Ed25519 is the only
// algorithm, and payloadType is pinned to one value in v0.1.
package catalogue

import (
	"crypto/ed25519"
	"strconv"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// PayloadType is the only accepted DSSE payload type in v0.1 (41 bytes).
const PayloadType = "application/vnd.sealrun.catalogue.v1+json"

const (
	maxEnvelopeBytes = 1 << 20   // 1 MiB
	maxPayloadBytes  = 512 << 10 // 512 KiB
)

type envelope struct {
	payloadType string
	payload     []byte
	keyID       string
	signature   []byte
}

// decodeEnvelope strictly decodes the DSSE envelope shell: size, UTF-8,
// one JSON object, exact keys, no duplicates, pinned payloadType,
// exactly one signature, keyid form, canonical base64, payload size
// bounds, signature length. The payload bytes are returned exactly as
// decoded; they are not parsed here (that happens only after trust lookup
// and signature verification). Any failure is catalogue_invalid.
func decodeEnvelope(data []byte) (*envelope, error) {
	invalid := func(format string, args ...any) error {
		return rejection.New(rejection.CodeCatalogueInvalid, format, args...)
	}
	if len(data) > maxEnvelopeBytes {
		return nil, invalid("envelope exceeds %d bytes", maxEnvelopeBytes)
	}
	if err := scanJSON(data, maxJSONDepth); err != nil {
		return nil, invalid("envelope: %v", err)
	}
	generic, err := decodeGeneric(data)
	if err != nil {
		return nil, invalid("envelope: %v", err)
	}
	if containsNull(generic) {
		return nil, invalid("envelope contains null")
	}
	obj, ok := asObject(generic)
	if !ok {
		return nil, invalid("envelope is not a JSON object")
	}
	keys := keySet("payloadType", "payload", "signatures")
	if err := checkObjectKeys(obj, keys, keys); err != nil {
		return nil, invalid("envelope: %v", err)
	}
	payloadType, ok := asString(obj["payloadType"])
	if !ok {
		return nil, invalid("payloadType is not a string")
	}
	if payloadType != PayloadType {
		return nil, invalid("payloadType %q is not supported", payloadType)
	}
	payloadStr, ok := asString(obj["payload"])
	if !ok {
		return nil, invalid("payload is not a string")
	}
	payload, err := canonicalBase64(payloadStr)
	if err != nil {
		return nil, invalid("payload: %v", err)
	}
	if len(payload) == 0 {
		return nil, invalid("payload is empty")
	}
	if len(payload) > maxPayloadBytes {
		return nil, invalid("payload exceeds %d bytes", maxPayloadBytes)
	}
	sigs, ok := asArray(obj["signatures"])
	if !ok {
		return nil, invalid("signatures is not an array")
	}
	if len(sigs) != 1 {
		return nil, invalid("signatures must contain exactly one entry, got %d", len(sigs))
	}
	sigObj, ok := asObject(sigs[0])
	if !ok {
		return nil, invalid("signature entry is not an object")
	}
	sigKeys := keySet("keyid", "sig")
	if err := checkObjectKeys(sigObj, sigKeys, sigKeys); err != nil {
		return nil, invalid("signature entry: %v", err)
	}
	keyID, ok := asString(sigObj["keyid"])
	if !ok {
		return nil, invalid("keyid is not a string")
	}
	if !isKeyIDForm(keyID) {
		return nil, invalid("keyid is malformed")
	}
	sigStr, ok := asString(sigObj["sig"])
	if !ok {
		return nil, invalid("sig is not a string")
	}
	sigBytes, err := canonicalBase64(sigStr)
	if err != nil {
		return nil, invalid("sig: %v", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return nil, invalid("sig decodes to %d bytes, want %d", len(sigBytes), ed25519.SignatureSize)
	}
	return &envelope{
		payloadType: payloadType,
		payload:     payload,
		keyID:       keyID,
		signature:   sigBytes,
	}, nil
}

// isKeyIDForm reports whether s matches ^[0-9a-f]{64}$.
func isKeyIDForm(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// pae builds the DSSE Pre-Auth-Encoding:
//
//	"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
//
// where SP is one space byte and LEN is the byte length in decimal ASCII
// with no leading zeros. The payload is the exact decoded payload bytes,
// never re-serialised. For the pinned payload type the PAE begins with
// "DSSEv1 41 application/vnd.sealrun.catalogue.v1+json ".
func pae(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len("DSSEv1 ")+len(strconv.Itoa(len(payloadType)))+1+len(payloadType)+1+len(strconv.Itoa(len(payload)))+1+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}
