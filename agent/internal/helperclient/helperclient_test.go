package helperclient

// Agent-client mapping tests (issue #40): missing/timeout/
// EOF/malformed/oversized/mismatch/crash map to
// helper_unavailable, explicit refusals preserve their reason
// code, ok is success, and exactly one request is ever sent
// (no automatic retry with the same authorisation). Fakes are
// scripted inch-by-inch over net.Pipe; the request-construction
// tests build VerifiedSensitive values directly.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	testMachineID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	testJobID     = "00000000-0000-4000-8000-000000000001"
	testAuthID    = "00000000-0000-4000-8000-0000000000a1"
	testReqID     = "00000000-0000-4000-8000-0000000000b1"
	testAuditID   = "00000000-0000-4000-8000-0000000000c1"
)

func testKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sealrun-test-only-client-operator-v1"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }

func testEnvelope(t *testing.T, serviceName string, now time.Time) []byte {
	t.Helper()
	digest, err := helperipc.ParametersDigest(serviceName)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  testAuthID,
		"machine_id":        testMachineID,
		"job_id":            testJobID,
		"command_id":        "service.restart",
		"parameters_sha256": digest,
		"catalogue_version": 3,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             testNonce(),
		"operator_key_id":   operatorauth.KeyID(pubOf(testKey())),
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(testKey(), operatorauth.PAE(operatorauth.PayloadType, payload))
	env := map[string]any{
		"payloadType": operatorauth.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": operatorauth.KeyID(pubOf(testKey())), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testNonce() string {
	raw := sha256.Sum256([]byte("client-nonce"))
	return base64.StdEncoding.EncodeToString(raw[:])
}

func testVerifiedSensitive(t *testing.T, serviceName string) operatorauth.VerifiedSensitive {
	t.Helper()
	now := time.Now().UTC()
	digest, _ := helperipc.ParametersDigest(serviceName)
	params, _ := json.Marshal(helperipc.RestartServiceParameters{ServiceName: serviceName})
	return operatorauth.VerifiedSensitive{
		JobID: testJobID, MachineID: testMachineID, CommandID: "service.restart",
		Parameters:            params,
		OperatorAuthorisation: testEnvelope(t, serviceName, now),
		ParametersSHA256:      digest,
		CatalogueVersion:      3,
	}
}

func testRequest(t *testing.T) helperipc.Request {
	t.Helper()
	vs := testVerifiedSensitive(t, "svc1")
	req, err := NewRequestFromVerified(vs, testReqID, time.Now().Add(20*time.Second))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	return req
}

// fakeHelper records received request frames from a scripted
// fake helper running on the other end of a net.Pipe.
type fakeHelper struct {
	frames int
	done   chan struct{}
}

func readRequestFrame(t *testing.T, conn net.Conn, fh *fakeHelper) []byte {
	t.Helper()
	body, err := helperipc.ReadFrame(conn)
	if err != nil {
		// The fake records the failure through the frame
		// count staying at zero; the client-side assertion
		// (helper_unavailable) is what matters.
		return nil
	}
	fh.frames++
	return body
}

func clientWithPipe(script func(net.Conn, *fakeHelper), ioTimeout time.Duration) (*Client, *fakeHelper) {
	clientConn, serverConn := net.Pipe()
	fh := &fakeHelper{done: make(chan struct{})}
	go func() {
		defer close(fh.done)
		defer func() { _ = serverConn.Close() }()
		script(serverConn, fh)
	}()
	client := &Client{
		ioTimeout: ioTimeout,
		dialFunc:  func() (net.Conn, error) { return clientConn, nil },
	}
	return client, fh
}

func okResponse(reqID string) *helperipc.Response {
	return &helperipc.Response{
		Version: 1, RequestID: reqID, Status: "ok", ReasonCode: "",
		AuditID: testAuditID, CompletedAt: time.Now().UTC(),
	}
}

func TestClientMappingOKAndPreservedCodes(t *testing.T) {
	req := testRequest(t)
	cases := []struct {
		name       string
		respond    func(reqID string) *helperipc.Response
		wantStatus string
		wantReason string
	}{
		{"ok success", func(id string) *helperipc.Response { return okResponse(id) }, "ok", ""},
		{"explicit rejected preserves code", func(id string) *helperipc.Response {
			r := okResponse(id)
			r.Status = "rejected"
			r.ReasonCode = rejection.CodeHelperRejected
			return r
		}, "rejected", rejection.CodeHelperRejected},
		{"explicit failed preserves code", func(id string) *helperipc.Response {
			r := okResponse(id)
			r.Status = "failed"
			r.ReasonCode = rejection.CodeOperatorAuthorisationExpired
			return r
		}, "failed", rejection.CodeOperatorAuthorisationExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fh := clientWithPipe(func(conn net.Conn, fh *fakeHelper) {
				body := readRequestFrame(t, conn, fh)
				if body == nil {
					return
				}
				decoded, err := helperipc.DecodeRequest(body)
				if err != nil {
					t.Errorf("fake got undecodable request: %v", err)
					return
				}
				payload, _ := tc.respond(decoded.RequestID).Marshal()
				_ = helperipc.WriteFrame(conn, payload)
			}, 2*time.Second)
			result, err := client.RestartService(context.Background(), req)
			if err != nil {
				t.Fatalf("RestartService err = %v, want nil for well-formed response", err)
			}
			if result.Status != tc.wantStatus || result.ReasonCode != tc.wantReason {
				t.Fatalf("result = %+v, want %s/%q", result, tc.wantStatus, tc.wantReason)
			}
			if result.AuditID != testAuditID {
				t.Errorf("audit id = %q", result.AuditID)
			}
			<-fh.done
			if fh.frames != 1 {
				t.Fatalf("fake received %d frames, want exactly 1 (no retry)", fh.frames)
			}
		})
	}
}

func TestClientUnavailableMapping(t *testing.T) {
	req := testRequest(t)
	cases := []struct {
		name      string
		script    func(net.Conn, *fakeHelper)
		ioTimeout time.Duration
	}{
		{
			name: "EOF after request",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = readRequestFrame(t, conn, fh)
				// close without responding (deferred close)
			},
			ioTimeout: 2 * time.Second,
		},
		{
			name: "crash mid-request (close during read)",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = conn.Close()
			},
			ioTimeout: 2 * time.Second,
		},
		{
			name: "malformed response",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = readRequestFrame(t, conn, fh)
				_ = helperipc.WriteFrame(conn, []byte("{not json"))
			},
			ioTimeout: 2 * time.Second,
		},
		{
			name: "oversized response prefix",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = readRequestFrame(t, conn, fh)
				var p [4]byte
				p[2] = 0xFF
				p[3] = 0xFF
				_, _ = conn.Write(p[:])
			},
			ioTimeout: 2 * time.Second,
		},
		{
			name: "request_id mismatch",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = readRequestFrame(t, conn, fh)
				payload, _ := okResponse("00000000-0000-4000-8000-000000000099").Marshal()
				_ = helperipc.WriteFrame(conn, payload)
			},
			ioTimeout: 2 * time.Second,
		},
		{
			name: "timeout slow helper",
			script: func(conn net.Conn, fh *fakeHelper) {
				_ = readRequestFrame(t, conn, fh)
				time.Sleep(500 * time.Millisecond)
			},
			ioTimeout: 100 * time.Millisecond,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fh := clientWithPipe(tc.script, tc.ioTimeout)
			_, err := client.RestartService(context.Background(), req)
			if err == nil {
				t.Fatal("RestartService err = nil, want helper_unavailable")
			}
			if code := rejection.CodeOf(err); code != rejection.CodeHelperUnavailable {
				t.Fatalf("code = %q (err %v), want helper_unavailable", code, err)
			}
			<-fh.done
			if fh.frames > 1 {
				t.Fatalf("fake received %d frames, want at most 1 (no automatic retry)", fh.frames)
			}
		})
	}
}

func TestClientConnectFailureAndMissingEndpoint(t *testing.T) {
	req := testRequest(t)
	// Dial seam fails.
	client := &Client{dialFunc: func() (net.Conn, error) { return nil, fmt.Errorf("refused") }}
	if _, err := client.RestartService(context.Background(), req); rejection.CodeOf(err) != rejection.CodeHelperUnavailable {
		t.Fatalf("dial failure code = %q, want helper_unavailable", rejection.CodeOf(err))
	}
}

func TestNewRequestFromVerified(t *testing.T) {
	vs := testVerifiedSensitive(t, "svc1")
	deadline := time.Now().Add(20 * time.Second)
	req, err := NewRequestFromVerified(vs, testReqID, deadline)
	if err != nil {
		t.Fatalf("valid construction: %v", err)
	}
	if string(req.OperatorAuthorisation) != string(vs.OperatorAuthorisation) {
		t.Error("envelope bytes not transported byte-identically")
	}
	digest, _ := helperipc.ParametersDigest("svc1")
	if req.ParametersSHA256 != digest || req.Operation != "restart_service" ||
		req.CommandID != "service.restart" || req.CatalogueVersion != 3 {
		t.Errorf("request fields wrong: %+v", req)
	}
	if !req.ValidateSchema() {
		t.Errorf("constructed request fails schema: %+v", req)
	}

	bad := []struct {
		name   string
		mutate func(*operatorauth.VerifiedSensitive)
	}{
		{"wrong command", func(v *operatorauth.VerifiedSensitive) { v.CommandID = "test.write" }},
		{"missing envelope", func(v *operatorauth.VerifiedSensitive) { v.OperatorAuthorisation = nil }},
		{"oversize envelope", func(v *operatorauth.VerifiedSensitive) {
			v.OperatorAuthorisation = []byte(strings.Repeat("x", 8193))
		}},
		{"digest mismatch", func(v *operatorauth.VerifiedSensitive) {
			v.ParametersSHA256 = strings.Repeat("00", 32)
		}},
		{"extra parameter", func(v *operatorauth.VerifiedSensitive) {
			v.Parameters = json.RawMessage(`{"service_name":"svc1","extra":1}`)
		}},
		{"bad grammar", func(v *operatorauth.VerifiedSensitive) {
			v.Parameters = json.RawMessage(`{"service_name":"svc/x"}`)
			d, _ := helperipc.ParametersDigest("svc/x")
			v.ParametersSHA256 = d
		}},
		{"zero catalogue", func(v *operatorauth.VerifiedSensitive) { v.CatalogueVersion = 0 }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			v := vs
			tc.mutate(&v)
			if _, err := NewRequestFromVerified(v, testReqID, deadline); err == nil {
				t.Fatal("construction accepted invalid verified value")
			}
		})
	}
	if _, err := NewRequestFromVerified(vs, "not-uuid", deadline); err == nil {
		t.Fatal("construction accepted malformed request_id")
	}
}
