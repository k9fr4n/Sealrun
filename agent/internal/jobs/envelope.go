// DSSE job envelope decoding and Pre-Auth-Encoding (PAE).
//
// The job envelope discipline mirrors the v0.1 catalogue
// envelope exactly, with the job payloadType pinned: exactly one
// JSON object with payloadType, payload and signatures (exactly
// one signature), canonical standard base64, decoded payload
// 1..32 KiB, signature exactly 64 bytes, serialised envelope at
// most 64 KiB. The payload bytes are returned exactly as decoded
// and are never parsed before the pinned-key and signature
// steps (pipeline steps 2–3).
package jobs

import (
	"crypto/ed25519"
	"strconv"
)

// PayloadType is the only accepted DSSE payload type for jobs
// (35 bytes). Any other value — the catalogue or result types, a
// future v2, different case — is job_invalid (domain separation).
const PayloadType = "application/vnd.sealrun.job.v1+json"

type envelope struct {
	payloadType string
	payload     []byte
	keyID       string
	signature   []byte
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

// decodeEnvelope strictly decodes one serialised envelope as it
// appears in the batch. ok=false is pipeline step 1 (job_invalid);
// no payload semantics are evaluated here.
func decodeEnvelope(data []byte) (*envelope, bool) {
	if len(data) == 0 || len(data) > maxEnvelopeBytes {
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
	if err != nil || len(payload) == 0 || len(payload) > maxPayloadBytes {
		return nil, false
	}
	// Signatures: an array of exactly one object with exactly
	// keyid and sig. Walk the raw value directly so element
	// count, types and duplicate keys are all strict here.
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
	return &envelope{
		payloadType: payloadType,
		payload:     payload,
		keyID:       keyID,
		signature:   sigBytes,
	}, true
}

// pae builds the DSSE Pre-Auth-Encoding:
//
//	"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
//
// Lengths are decimal ASCII with no leading zeros; the payload
// is the exact decoded payload bytes, never re-serialised. For
// the job payloadType the PAE begins
// "DSSEv1 35 application/vnd.sealrun.job.v1+json ".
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
