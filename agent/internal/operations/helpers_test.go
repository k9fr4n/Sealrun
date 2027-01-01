package operations

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

const testMachineID = "22222222-2222-4222-8222-222222222222"

var testNow = time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC) // a Monday

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testSigner() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	seed := sha256.Sum256([]byte("sealrun-test-only-machine-key-v1"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub, _ := priv.Public().(ed25519.PublicKey)
	return priv, pub, nil
}

type fakeClient struct {
	mu      sync.Mutex
	handler func(call transport.Call) (transport.Result, error)
	calls   []transport.Call
}

func (f *fakeClient) Do(_ context.Context, call transport.Call) (transport.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	h := f.handler
	f.mu.Unlock()
	if h == nil {
		return transport.Result{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte("{}")}, nil
	}
	return h(call)
}

func (f *fakeClient) Heartbeat(context.Context, transport.StatusProvider, time.Time, time.Duration) (transport.HeartbeatResult, error) {
	return transport.HeartbeatResult{}, nil
}

func (f *fakeClient) ClientCertificateValidAt(time.Time) bool { return true }
func (f *fakeClient) ServerName() string                      { return "fake" }
func (f *fakeClient) CloseIdleConnections()                   {}

func (f *fakeClient) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeClient) lastBody() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1].Body
}

// ackBody builds a strict acknowledgement accepting every sent
// update in the captured request body.
func ackBody(t *testing.T, body []byte) []byte {
	t.Helper()
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	raw, err := base64DecodeForTest(env.Payload)
	if err != nil {
		t.Fatalf("payload b64: %v", err)
	}
	var payload batchPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	results := make([]map[string]any, len(payload.Updates))
	for i, u := range payload.Updates {
		results[i] = map[string]any{
			"operation_id": u.OperationID, "seq": u.Seq, "disposition": "accepted",
		}
	}
	out, err := json.Marshal(map[string]any{
		"protocol_version": "1", "machine_id": testMachineID,
		"batch_id": payload.BatchID, "results": results,
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func base64DecodeForTest(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func newTestManager(t *testing.T, dir string, clock *fakeClock, client transport.ClientOps) *Manager {
	t.Helper()
	return NewManager(ManagerConfig{
		StateDir:  dir,
		MachineID: testMachineID,
		Now:       clock.now,
		Client:    client,
		Signer:    testSigner,
	})
}

func seqUUID(n int) string {
	return fmt.Sprintf("11111111-1111-4111-8111-%012d", n)
}

func jobUUID(n int) string {
	return fmt.Sprintf("33333333-3333-4333-8333-%012d", n)
}

func testCreateInput(n int, family, command string, at time.Time, bootHash *string) CreateInput {
	params := json.RawMessage(`{"service_name":"svc"}`)
	if family == FamilyProcessTerminate {
		params = json.RawMessage(`{"pid":42}`)
	}
	if family == FamilySystemReboot {
		params = json.RawMessage(`{"delay_seconds":3600}`)
	}
	if family == FamilyUpdatesInstall {
		params = json.RawMessage(`{}`)
	}
	return CreateInput{
		OperationID:      seqUUID(n),
		Family:           family,
		CommandID:        command,
		JobID:            jobUUID(n),
		CatalogueVersion: 7,
		ParametersSHA256: fmt.Sprintf("%064x", n+1000),
		AuthorisationID:  fmt.Sprintf("44444444-4444-4444-8444-%012d", n),
		State:            StateAdmitted,
		Phase:            InitialRunningPhase(family),
		ExecuteAt:        at,
		AdmittedAt:       at,
		LockKeySHA256:    LockKeySHA256(LockKeyFor(family, params)),
		BootIDSHA256:     bootHash,
	}
}

func contextForTest() context.Context { return context.Background() }
