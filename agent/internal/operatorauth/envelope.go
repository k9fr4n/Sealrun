// DSSE operator-authorisation envelope decoding and PAE.
//
// The envelope discipline mirrors the catalogue, job and result
// envelopes with the operator payloadType pinned: exactly one
// JSON object with payloadType, payload and signatures (exactly
// one signature), canonical standard base64, serialised envelope
// at most 8192 bytes as it appears in the job payload, decoded
// payload 1..4096 bytes, signature exactly 64 bytes, keyid the
// lowercase hex SHA-256 fingerprint form. Caps are enforced here,
// before any signature work. Every failure is
// operator_authorisation_invalid (pipeline step 14).
package operatorauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// PayloadType is the only accepted DSSE payload type for operator
// authorisations. Any other value — the catalogue, job or result
// types, a future v2, different case — is
// operator_authorisation_invalid (domain separation).
const PayloadType = "application/vnd.sealrun.operator-authorisation.v1+json"

// Capability is the heartbeat capability string advertising
// operator-authorisation support. It is a hint only, never an
// authorisation input.
const Capability = "operator-authorisation.v1"

// Size caps, checked before signature verification.
const (
	MaxEnvelopeBytes = 8192
	MaxPayloadBytes  = 4096
)

// Envelope is one strictly decoded operator-authorisation DSSE
// envelope. Payload is the exact decoded payload bytes, never
// re-serialised.
type Envelope struct {
	PayloadType string
	Payload     []byte
	KeyID       string
	Signature   []byte
}

var envelopeFields = map[string]bool{
	"payloadType": true,
	"payload":     true,
	"signatures":  true,
}

var signatureFields = map[string]bool{
	"keyid": true,
	"sig":   true,
}

// DecodeEnvelope strictly decodes one serialised envelope as it
// appears in the job payload. ok=false is pipeline step 14
// (operator_authorisation_invalid); no payload semantics are
// evaluated here.
func DecodeEnvelope(data []byte) (*Envelope, bool) {
	if len(data) == 0 || len(data) > MaxEnvelopeBytes {
		return nil, false
	}
	if err := scanJSON(data); err != nil {
		return nil, false
	}
	fields, ok := objectFields(data, envelopeFields)
	if !ok || len(fields) != len(envelopeFields) {
		return nil, false
	}
	payloadType, ok := strictStringField(fields["payloadType"])
	if !ok || payloadType != PayloadType {
		return nil, false
	}
	payloadStr, ok := strictStringField(fields["payload"])
	if !ok {
		return nil, false
	}
	payload, err := canonicalBase64(payloadStr)
	if err != nil || len(payload) == 0 || len(payload) > MaxPayloadBytes {
		return nil, false
	}
	sigs, ok := splitRawArray(fields["signatures"])
	if !ok || len(sigs) != 1 {
		return nil, false
	}
	sigFields, ok := objectFields(sigs[0], signatureFields)
	if !ok || len(sigFields) != len(signatureFields) {
		return nil, false
	}
	keyID, ok := strictStringField(sigFields["keyid"])
	if !ok || !isLowerHex64(keyID) {
		return nil, false
	}
	sigStr, ok := strictStringField(sigFields["sig"])
	if !ok {
		return nil, false
	}
	sigBytes, err := canonicalBase64(sigStr)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, false
	}
	return &Envelope{
		PayloadType: payloadType,
		Payload:     payload,
		KeyID:       keyID,
		Signature:   sigBytes,
	}, true
}

// PAE builds the DSSE Pre-Auth-Encoding:
//
//	"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
//
// Lengths are decimal ASCII with no leading zeros; the payload
// is the exact decoded payload bytes, never re-serialised.
func PAE(payloadType string, payload []byte) []byte {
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

// KeyID returns the lowercase hex SHA-256 fingerprint of pub, or
// "" if pub is not a 32-byte Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}
