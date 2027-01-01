package checks

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// batchPayload is the signed POST /v1/events payload: exactly
// these five fields.
type batchPayload struct {
	ProtocolVersion string  `json:"protocol_version"`
	MachineID       string  `json:"machine_id"`
	BatchID         string  `json:"batch_id"`
	SentAt          string  `json:"sent_at"`
	Events          []Event `json:"events"`
}

type dsseSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

// keyIDOf is the DSSE keyid rule: lowercase hex SHA-256 of the
// raw public key (the merged results convention).
func keyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// pae builds the DSSE Pre-Auth-Encoding:
// "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload.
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

// signBatch seals one batch payload in a DSSE envelope with
// exactly one machine-key signature.
func signBatch(priv ed25519.PrivateKey, pub ed25519.PublicKey, machineID, batchID string, sentAt time.Time, events []Event) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("checks: signing key invalid")
	}
	payload, err := json.Marshal(batchPayload{
		ProtocolVersion: ProtocolVersion,
		MachineID:       machineID,
		BatchID:         batchID,
		SentAt:          sentAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Events:          events,
	})
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, pae(PayloadType, payload))
	env := dsseEnvelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{KeyID: keyIDOf(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	return json.Marshal(env)
}

// newUUIDv4 returns a canonical lowercase UUIDv4 from crypto/rand.
func newUUIDv4() string {
	var buf [36]byte
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		// crypto/rand failure: fall back to a hashed timestamp
		// reading so an identifier is still produced; uniqueness
		// then rests on the nanosecond clock. Production entropy
		// failure this deep is a platform failure either way.
		sum := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		copy(raw[:], sum[:16])
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	hex.Encode(buf[0:8], raw[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], raw[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], raw[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], raw[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], raw[10:16])
	return string(buf[:])
}

// RejectedEvent is one rejected entry of an acknowledgement.
type RejectedEvent struct {
	EventID    string `json:"event_id"`
	ReasonCode string `json:"reason_code"`
}

// Ack is a validated acknowledgement partition.
type Ack struct {
	Accepted  []string
	Duplicate []string
	Rejected  []RejectedEvent
	// RemovableIDs holds accepted and duplicate identifiers
	// (both leave the queue as delivered).
	RemovableIDs map[string]bool
	RejectedIDs  map[string]bool
}

var ackFields = map[string]bool{
	"protocol_version":    true,
	"machine_id":          true,
	"batch_id":            true,
	"accepted_event_ids":  true,
	"duplicate_event_ids": true,
	"rejected":            true,
}

var ackRejectedFields = map[string]bool{
	"event_id":    true,
	"reason_code": true,
}

// DecodeAck strictly decodes an acknowledgement body (amended
// pin H: six fields) and verifies it partitions exactly the sent
// batch: every sent event_id appears exactly once across the
// three arrays and no unknown identifier appears. Any defect is a
// malformed acknowledgement; the caller retains the whole batch.
func DecodeAck(data []byte, machineID, batchID string, sentIDs []string) (Ack, error) {
	fail := func(detail string) (Ack, error) {
		return Ack{}, fmt.Errorf("checks: malformed acknowledgement (%s)", detail)
	}
	if len(data) > MaxAckBytes {
		return fail("oversized")
	}
	if !utf8.Valid(data) {
		return fail("invalid-utf8")
	}
	fields, ok := strictObject(data, ackFields)
	if !ok || len(fields) != len(ackFields) {
		return fail("field-set")
	}
	version, ok := strictString(fields["protocol_version"])
	if !ok || version != ProtocolVersion {
		return fail("protocol-version")
	}
	machine, ok := strictString(fields["machine_id"])
	if !ok || machine != machineID {
		return fail("machine-id")
	}
	batch, ok := strictString(fields["batch_id"])
	if !ok || batch != batchID {
		return fail("batch-id")
	}
	accepted, ok := strictStringList(fields["accepted_event_ids"])
	if !ok {
		return fail("accepted-type")
	}
	duplicate, ok := strictStringList(fields["duplicate_event_ids"])
	if !ok {
		return fail("duplicate-type")
	}
	rejected, ok := strictRejectedList(fields["rejected"])
	if !ok {
		return fail("rejected-type")
	}
	sent := make(map[string]bool, len(sentIDs))
	for _, id := range sentIDs {
		sent[id] = true
	}
	seen := map[string]bool{}
	ack := Ack{Accepted: accepted, Duplicate: duplicate, Rejected: rejected,
		RemovableIDs: map[string]bool{}, RejectedIDs: map[string]bool{}}
	mark := func(id string, bucket map[string]bool) bool {
		if !sent[id] || seen[id] {
			return false
		}
		seen[id] = true
		bucket[id] = true
		return true
	}
	for _, id := range accepted {
		if !mark(id, ack.RemovableIDs) {
			return fail("accepted-partition")
		}
	}
	for _, id := range duplicate {
		if !mark(id, ack.RemovableIDs) {
			return fail("duplicate-partition")
		}
	}
	for _, r := range rejected {
		if !mark(r.EventID, ack.RejectedIDs) {
			return fail("rejected-partition")
		}
	}
	if len(seen) != len(sent) {
		return fail("incomplete-partition")
	}
	return ack, nil
}

// strictObject decodes one JSON object with duplicate-key and
// unknown-field rejection and no trailing data.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

func strictString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func strictStringList(raw json.RawMessage) ([]string, bool) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, "[") {
		return nil, false
	}
	var list []string
	dec := json.NewDecoder(strings.NewReader(text))
	var elems []json.RawMessage
	if err := dec.Decode(&elems); err != nil {
		return nil, false
	}
	for _, elem := range elems {
		s, ok := strictString(elem)
		if !ok {
			return nil, false
		}
		list = append(list, s)
	}
	if list == nil {
		list = []string{}
	}
	return list, true
}

func strictRejectedList(raw json.RawMessage) ([]RejectedEvent, bool) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, "[") {
		return nil, false
	}
	var elems []json.RawMessage
	dec := json.NewDecoder(strings.NewReader(text))
	if err := dec.Decode(&elems); err != nil {
		return nil, false
	}
	out := []RejectedEvent{}
	for _, elem := range elems {
		fields, ok := strictObject(elem, ackRejectedFields)
		if !ok || len(fields) != len(ackRejectedFields) {
			return nil, false
		}
		id, ok1 := strictString(fields["event_id"])
		reason, ok2 := strictString(fields["reason_code"])
		if !ok1 || !ok2 || reason != "event_invalid" {
			return nil, false
		}
		out = append(out, RejectedEvent{EventID: id, ReasonCode: reason})
	}
	return out, true
}
