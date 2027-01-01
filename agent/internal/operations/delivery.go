// The signed operation-updates channel (issue #69): POST
// /v1/operations with one DSSE envelope signed by the machine
// identity key, at most 20 updates and 256 KiB of serialised
// envelope per batch, persistent assigned batches retransmitted
// byte-identical, and a strict acknowledgement partitioning
// every sent update into accepted/duplicate/rejected.
// Malformed acknowledgements and non-200 statuses remove
// nothing; a 404 pauses delivery until opt-in is re-signalled.
package operations

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// batchPayload is the signed POST /v1/operations payload:
// exactly these five fields.
type batchPayload struct {
	ProtocolVersion string   `json:"protocol_version"`
	BatchID         string   `json:"batch_id"`
	MachineID       string   `json:"machine_id"`
	SentAt          string   `json:"sent_at"`
	Updates         []Update `json:"updates"`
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
// raw public key (the merged results/events convention).
func keyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// pae builds the DSSE Pre-Auth-Encoding.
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

// signOperationsBatch seals one batch payload in a DSSE
// envelope with exactly one machine-key signature.
func signOperationsBatch(priv ed25519.PrivateKey, pub ed25519.PublicKey, machineID, batchID string, sentAt time.Time, updates []Update) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("operations: signing key invalid")
	}
	payload, err := json.Marshal(batchPayload{
		ProtocolVersion: ProtocolVersion,
		BatchID:         batchID,
		MachineID:       machineID,
		SentAt:          sentAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Updates:         updates,
	})
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, pae(OperationsPayloadType, payload))
	env := dsseEnvelope{
		PayloadType: OperationsPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{KeyID: keyIDOf(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	return json.Marshal(env)
}

// SentRef identifies one sent update in an acknowledgement.
type SentRef struct {
	OperationID string
	Seq         int64
}

// RejectedRef is one rejected acknowledgement entry.
type RejectedRef struct {
	Ref    SentRef
	Reason string
}

// AckResult is a validated acknowledgement partition.
type AckResult struct {
	Accepted     []SentRef
	Duplicate    []SentRef
	Rejected     []RejectedRef
	ReasonCounts map[string]int
}

var ackTopFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "batch_id": true, "results": true,
}

var ackRejectedReasons = map[string]bool{
	"invalid": true, "unknown_operation": true, "sequence_conflict": true,
}

// DecodeAck strictly decodes an acknowledgement body and
// verifies it partitions exactly the sent batch by
// (operation_id, seq): every sent update appears exactly once,
// no unknown identifier appears, and rejected entries carry a
// reason from the closed enumeration. Any defect is a
// malformed acknowledgement; the caller retains the batch.
func DecodeAck(data []byte, machineID, batchID string, sent []SentRef) (AckResult, error) {
	fail := func(detail string) (AckResult, error) {
		return AckResult{}, fmt.Errorf("operations: malformed acknowledgement (%s)", detail)
	}
	if len(data) > MaxAckBytes {
		return fail("oversized")
	}
	if !utf8.Valid(data) {
		return fail("invalid-utf8")
	}
	if err := scanJSON(data); err != nil {
		return fail("malformed-json")
	}
	fields, ok := objectFields(data, ackTopFields)
	if !ok || len(fields) != len(ackTopFields) {
		return fail("field-set")
	}
	version, ok := strictStringField(fields["protocol_version"])
	if !ok || version != ProtocolVersion {
		return fail("protocol-version")
	}
	machine, ok := strictStringField(fields["machine_id"])
	if !ok || machine != machineID {
		return fail("machine-id")
	}
	batch, ok := strictStringField(fields["batch_id"])
	if !ok || batch != batchID {
		return fail("batch-id")
	}
	rawResults, ok := splitRawArray(fields["results"])
	if !ok {
		return fail("results-type")
	}
	sentSet := make(map[SentRef]bool, len(sent))
	for _, ref := range sent {
		sentSet[ref] = true
	}
	seen := make(map[SentRef]bool, len(sent))
	out := AckResult{ReasonCounts: map[string]int{}}
	for _, raw := range rawResults {
		entryFields, ok := objectFields(raw, map[string]bool{
			"operation_id": true, "seq": true, "disposition": true, "reason": true,
		})
		if !ok {
			return fail("result-fields")
		}
		opID, ok1 := strictStringField(entryFields["operation_id"])
		seq, ok2 := strictInt64Field(entryFields["seq"])
		disposition, ok3 := strictStringField(entryFields["disposition"])
		if !ok1 || !ok2 || !ok3 || seq < 1 {
			return fail("result-types")
		}
		ref := SentRef{OperationID: opID, Seq: seq}
		if !sentSet[ref] || seen[ref] {
			return fail("result-partition")
		}
		seen[ref] = true
		_, hasReason := entryFields["reason"]
		switch disposition {
		case "accepted":
			if hasReason {
				return fail("accepted-reason")
			}
			out.Accepted = append(out.Accepted, ref)
		case "duplicate":
			if hasReason {
				return fail("duplicate-reason")
			}
			out.Duplicate = append(out.Duplicate, ref)
		case "rejected":
			if !hasReason {
				return fail("rejected-reason-missing")
			}
			reason, ok := strictStringField(entryFields["reason"])
			if !ok || !ackRejectedReasons[reason] {
				return fail("rejected-reason")
			}
			out.Rejected = append(out.Rejected, RejectedRef{Ref: ref, Reason: reason})
			out.ReasonCounts[reason]++
		default:
			return fail("disposition")
		}
	}
	if len(seen) != len(sentSet) {
		return fail("incomplete-partition")
	}
	return out, nil
}

// errSingleTooLarge is returned when one update cannot fit a
// batch alone (a programming error caught by tests; never
// truncated).
var errSingleTooLarge = errors.New("operations: single update exceeds batch cap")

// DeliverOnce attempts at most one batch transmission. It is
// a no-op without opt-in, while paused by a 404, while a batch
// is already in flight, while corrupt, or before the backoff
// instant. Batch assignment is persisted before the first
// send; an assigned batch is retransmitted byte-identical.
func (m *Manager) DeliverOnce(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if !m.optedIn || m.paused404 || m.stCorrupt || m.qCorrupt || m.delivering || m.client == nil || m.signer == nil {
		m.mu.Unlock()
		return nil
	}
	now := m.now()
	if !m.nextAttemptAt.IsZero() && now.Before(m.nextAttemptAt) {
		m.mu.Unlock()
		return nil
	}
	m.retryTerminalsLocked(now)
	if len(m.entries) == 0 {
		m.mu.Unlock()
		return nil
	}
	priv, pub, err := m.signer()
	if err != nil || len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		m.mu.Unlock()
		return fmt.Errorf("operations: signing key unavailable")
	}
	// Collect the batch: an assigned batch first (byte-identical
	// retransmission), else select oldest unassigned entries
	// that fit count and envelope caps together.
	var batchEntries []QueueEntry
	assigned := false
	freshAssigned := false
	for _, e := range m.entries {
		if e.BatchID != nil {
			batchEntries = append(batchEntries, e)
			assigned = true
			break
		}
	}
	if assigned {
		batchID := *batchEntries[0].BatchID
		for _, e := range m.entries[1:] {
			if e.BatchID != nil && *e.BatchID == batchID {
				batchEntries = append(batchEntries, e)
			}
		}
	} else {
		batchID, berr := helperipc.NewUUIDv4()
		if berr != nil {
			m.mu.Unlock()
			return berr
		}
		sentAt := now
		selected := 0
		for idx := range m.entries {
			if selected >= MaxBatchUpdates {
				break
			}
			candidate := append(cloneEntries(m.entries[:selected]), m.entries[idx])
			// candidate holds the first selected+1 entries only
			// when idx walks the prefix in order (unassigned
			// assignment never skips), which the loop
			// guarantees by taking the oldest first.
			env, serr := signOperationsBatch(priv, pub, m.machineID, batchID, sentAt, entryUpdates(candidate))
			if serr != nil {
				m.mu.Unlock()
				return serr
			}
			if len(env) > MaxBatchBytes {
				break
			}
			selected++
		}
		if selected == 0 {
			m.deliveryFailures++
			m.nextAttemptAt = now.Add(m.backoff.Delay(m.deliveryFailures, 0))
			m.mu.Unlock()
			return errSingleTooLarge
		}
		candidate := cloneEntries(m.entries)
		for i := 0; i < selected; i++ {
			candidate[i].BatchID = strPtr(batchID)
			candidate[i].SentAt = strPtr(formatTime(sentAt))
			candidate[i].Attempts++
		}
		if err := m.persistQueueLocked(candidate); err != nil {
			m.mu.Unlock()
			return err
		}
		batchEntries = cloneEntries(candidate[:selected])
		assigned = true
		freshAssigned = true
	}
	batchID := *batchEntries[0].BatchID
	sentAt, _ := parseStrictSeconds(*batchEntries[0].SentAt)
	updates := entryUpdates(batchEntries)
	envelope, err := signOperationsBatch(priv, pub, m.machineID, batchID, sentAt, updates)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if len(envelope) > MaxBatchBytes {
		m.deliveryFailures++
		m.nextAttemptAt = now.Add(m.backoff.Delay(m.deliveryFailures, 0))
		m.mu.Unlock()
		return errSingleTooLarge
	}
	m.delivering = true
	m.mu.Unlock()

	res, derr := m.client.Do(ctx, transport.Call{
		Method:      http.MethodPost,
		Path:        OperationsPath,
		Body:        envelope,
		RequestCap:  MaxBatchBytes,
		ResponseCap: MaxAckBytes,
	})

	m.mu.Lock()
	defer m.mu.Unlock()
	m.delivering = false
	failBatch := func(retryAfter time.Duration, pause404 bool) {
		if pause404 {
			m.paused404 = true
		}
		m.deliveryFailures++
		m.nextAttemptAt = m.now().Add(m.backoff.Delay(m.deliveryFailures, retryAfter))
		// Persist incremented attempt counts for a
		// retransmitted assigned batch (a freshly assigned
		// batch already counted its first attempt).
		if !freshAssigned {
			for i := range m.entries {
				if m.entries[i].BatchID != nil && *m.entries[i].BatchID == batchID {
					m.entries[i].Attempts++
				}
			}
		}
		_ = m.persistQueueLocked(cloneEntries(m.entries))
	}
	if derr != nil {
		var retryAfter time.Duration
		if typed, ok := transport.AsError(derr); ok {
			retryAfter = typed.RetryAfter
		}
		failBatch(retryAfter, false)
		return nil
	}
	if res.StatusCode == http.StatusNotFound {
		failBatch(0, true)
		return nil
	}
	if res.StatusCode != http.StatusOK {
		var retryAfter time.Duration
		if typed := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After")); typed != nil {
			if te, ok := transport.AsError(typed); ok {
				retryAfter = te.RetryAfter
			}
		}
		failBatch(retryAfter, false)
		return nil
	}
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		failBatch(0, false)
		if m.onAckMalformed != nil {
			cb := m.onAckMalformed
			n := len(batchEntries)
			m.mu.Unlock()
			cb(n)
			m.mu.Lock()
		}
		return nil
	}
	sent := make([]SentRef, len(batchEntries))
	for i, e := range batchEntries {
		sent[i] = SentRef{OperationID: e.OperationID, Seq: e.Seq}
	}
	ack, aerr := DecodeAck(res.Body, m.machineID, batchID, sent)
	if aerr != nil {
		failBatch(0, false)
		if m.onAckMalformed != nil {
			cb := m.onAckMalformed
			n := len(batchEntries)
			m.mu.Unlock()
			cb(n)
			m.mu.Lock()
		}
		return nil
	}
	// Remove every disposition; advance last_acked_seq for
	// accepted, duplicate and rejected alike (a rejected
	// terminal update is recorded through advancement so
	// retention purge is not blocked forever). State persists
	// before the queue so a crash re-sends idempotently.
	remove := map[SentRef]bool{}
	advance := map[string]int64{}
	note := func(ref SentRef) {
		remove[ref] = true
		if cur, ok := advance[ref.OperationID]; !ok || ref.Seq > cur {
			advance[ref.OperationID] = ref.Seq
		}
	}
	for _, ref := range ack.Accepted {
		note(ref)
	}
	for _, ref := range ack.Duplicate {
		note(ref)
	}
	for _, r := range ack.Rejected {
		note(r.Ref)
	}
	if len(advance) > 0 && !m.stCorrupt {
		candidate := make([]*Record, len(m.records))
		for i, rec := range m.records {
			clone := rec.Clone()
			if seq, ok := advance[clone.OperationID]; ok && seq > clone.LastAckedSeq {
				clone.LastAckedSeq = seq
			}
			candidate[i] = clone
		}
		_ = m.persistStateLocked(candidate)
	}
	kept := make([]QueueEntry, 0, len(m.entries))
	for _, e := range m.entries {
		if remove[SentRef{OperationID: e.OperationID, Seq: e.Seq}] {
			continue
		}
		kept = append(kept, e)
	}
	_ = m.persistQueueLocked(kept)
	m.deliveredCount += int64(len(ack.Accepted) + len(ack.Duplicate))
	m.rejectedCount += int64(len(ack.Rejected))
	m.deliveryFailures = 0
	m.nextAttemptAt = time.Time{}
	rejectedCb := m.onRejectedBatch
	acceptedN, duplicateN, rejectedN := len(ack.Accepted), len(ack.Duplicate), len(ack.Rejected)
	reasons := ack.ReasonCounts
	// Counts-only rejected-batch audit aggregate (major 1),
	// throttled once per hour per kind inside the Manager.
	aggFire := false
	var aggCounts map[string]int
	if rejectedN > 0 {
		aggCounts = map[string]int{"count": rejectedN}
		for reason, count := range reasons {
			aggCounts["reason_"+reason] = count
		}
		aggFire = m.aggregateDecisionLocked("rejected_updates", m.now())
	}
	m.mu.Unlock()
	if aggFire {
		m.fireAggregate("rejected_updates", aggCounts)
	}
	if rejectedN > 0 && rejectedCb != nil {
		rejectedCb(acceptedN, duplicateN, rejectedN, reasons)
	}
	m.mu.Lock()
	return nil
}

func entryUpdates(entries []QueueEntry) []Update {
	out := make([]Update, len(entries))
	for i, e := range entries {
		u := e.Update
		u.Percent = cloneIntPtr(e.Update.Percent)
		u.Result = append(json.RawMessage(nil), e.Update.Result...)
		out[i] = u
	}
	return out
}
