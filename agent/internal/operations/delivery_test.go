package operations

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// TestSignOperationsBatchKnownAnswer pins the DSSE envelope
// shape with the deterministic TEST-ONLY machine key from the
// protocol specification: exact payloadType, keyid rule, exact
// payload JSON (field order and values), and a signature that
// verifies over an independently built PAE.
func TestSignOperationsBatchKnownAnswer(t *testing.T) {
	priv, pub, err := testSigner()
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("sealrun-test-only-machine-key-v1"))
	wantPriv := ed25519.NewKeyFromSeed(seed[:])
	if !bytes.Equal(priv, wantPriv) {
		t.Fatal("test signer seed drift")
	}
	batchID := seqUUID(42)
	sentAt := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	updates := []Update{
		{
			OperationID: seqUUID(1), JobID: jobUUID(1), CommandID: "service.start",
			Family: FamilyServiceControl, Seq: 1, State: StateRunning, Phase: "queued",
			Percent: nil, ExecuteAt: "2026-12-28T10:00:00Z", UpdatedAt: "2026-12-28T10:00:00Z",
			Cancellable: false, Result: json.RawMessage("null"),
		},
	}
	envelope, err := signOperationsBatch(priv, pub, testMachineID, batchID, sentAt, updates)
	if err != nil {
		t.Fatal(err)
	}
	var env dsseEnvelope
	if err := json.Unmarshal(envelope, &env); err != nil {
		t.Fatal(err)
	}
	if env.PayloadType != OperationsPayloadType {
		t.Fatalf("payloadType=%q want %q", env.PayloadType, OperationsPayloadType)
	}
	if len(env.Signatures) != 1 {
		t.Fatalf("signatures=%d want 1", len(env.Signatures))
	}
	sum := sha256.Sum256(pub)
	if env.Signatures[0].KeyID != hex.EncodeToString(sum[:]) {
		t.Fatalf("keyid=%q", env.Signatures[0].KeyID)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	wantPayload := `{"protocol_version":"1","batch_id":"` + batchID + `","machine_id":"` + testMachineID +
		`","sent_at":"2026-12-28T10:00:00Z","updates":[{"operation_id":"` + seqUUID(1) +
		`","job_id":"` + jobUUID(1) + `","command_id":"service.start","family":"service_control","seq":1,"state":"running","phase":"queued","percent":null,"execute_at":"2026-12-28T10:00:00Z","updated_at":"2026-12-28T10:00:00Z","cancellable":false,"result":null}]}`
	if string(payload) != wantPayload {
		t.Fatalf("payload mismatch:\n got %s\nwant %s", payload, wantPayload)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	// Independent PAE construction.
	var paeBytes bytes.Buffer
	paeBytes.WriteString("DSSEv1 " + strconv.Itoa(len(OperationsPayloadType)) + " " + OperationsPayloadType +
		" " + strconv.Itoa(len(payload)) + " ")
	paeBytes.Write(payload)
	if !ed25519.Verify(pub, paeBytes.Bytes(), sig) {
		t.Fatal("signature does not verify over the PAE")
	}
}

func TestDecodeAckPartitionCases(t *testing.T) {
	sent := []SentRef{{OperationID: seqUUID(1), Seq: 1}, {OperationID: seqUUID(1), Seq: 2}, {OperationID: seqUUID(2), Seq: 1}}
	batch := seqUUID(9)
	mk := func(results string) []byte {
		return []byte(`{"protocol_version":"1","machine_id":"` + testMachineID + `","batch_id":"` + batch + `","results":[` + results + `]}`)
	}
	ok := mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted"},` +
		`{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"duplicate"},` +
		`{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"rejected","reason":"sequence_conflict"}`)
	ack, err := DecodeAck(ok, testMachineID, batch, sent)
	if err != nil {
		t.Fatal(err)
	}
	if len(ack.Accepted) != 1 || len(ack.Duplicate) != 1 || len(ack.Rejected) != 1 || ack.ReasonCounts["sequence_conflict"] != 1 {
		t.Fatalf("ack = %+v", ack)
	}
	bad := map[string][]byte{
		"missing entry":        mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted"}`),
		"duplicate entry":      mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted"},{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"unknown entry":        mk(`{"operation_id":"` + seqUUID(7) + `","seq":1,"disposition":"accepted"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"rejected no reason":   mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"rejected"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"accepted with reason": mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"accepted","reason":"invalid"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"bad reason":           mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"rejected","reason":"nope"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"unknown disposition":  mk(`{"operation_id":"` + seqUUID(1) + `","seq":1,"disposition":"maybe"},{"operation_id":"` + seqUUID(1) + `","seq":2,"disposition":"accepted"},{"operation_id":"` + seqUUID(2) + `","seq":1,"disposition":"accepted"}`),
		"wrong batch":          []byte(`{"protocol_version":"1","machine_id":"` + testMachineID + `","batch_id":"` + seqUUID(8) + `","results":[]}`),
	}
	for name, body := range bad {
		if _, err := DecodeAck(body, testMachineID, batch, sent); err == nil {
			t.Errorf("%s: malformed ack accepted", name)
		}
	}
}
